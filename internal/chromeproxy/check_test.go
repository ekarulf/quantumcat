package chromeproxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestServerCheckAndroidRoots(t *testing.T) {
	if runtime.GOOS != "android" {
		t.Skip("Android system roots")
	}
	roots, err := x509.SystemCertPool()
	if err != nil || len(roots.Subjects()) == 0 {
		t.Fatal("no Android system trust roots available")
	}
}

type checkPeer func(context.Context, uint16) (net.Conn, error)

func (p checkPeer) DialTCPPort(ctx context.Context, port uint16) (net.Conn, error) {
	return p(ctx, port)
}

func proxyReply(t *testing.T, reply string) Peer {
	return checkPeer(func(ctx context.Context, port uint16) (net.Conn, error) {
		if port != 4750 {
			t.Errorf("unexpected port %d", port)
		}
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > checkTimeout {
			t.Error("missing or excessive dial timeout")
		}
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			const want = "CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n"
			buf := make([]byte, len(want))
			if _, err := io.ReadFull(server, buf); err != nil || string(buf) != want {
				t.Error("incorrect CONNECT request")
				return
			}
			if reply != "" {
				_, _ = io.WriteString(server, reply)
			}
			if n, err := server.Read(buf); n != 0 || !errors.Is(err, io.EOF) {
				t.Errorf("expected immediate close without additional data: %d, %v", n, err)
			}
		}()
		return client, nil
	})
}

func TestServerCheckRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c ServerCheck
		if c.Request() || c.Result() != "" {
			t.Fatal("check available without a session")
		}
		var calls atomic.Int32
		home := checkPeer(func(context.Context, uint16) (net.Conn, error) {
			t.Error("attempted to use home")
			return nil, errors.New("home")
		})
		ready := checkPeer(func(ctx context.Context, port uint16) (net.Conn, error) {
			calls.Add(1)
			return proxyReply(t, "HTTP/1.1 502 Bad Gateway\r\n").DialTCPPort(ctx, port)
		})
		pool := &peerPool{slots: []Peer{home, slotPeer{ready, 1}, nil, slotPeer{proxyReply(t, "HTTP/1.0 403 private\r\n"), 3}}}
		d := Diagnostics{Timeline: new(Timeline)}
		ctx, cancel := context.WithCancel(WithServerCheck(WithDiagnostics(t.Context(), &d), &c))
		defer cancel()
		go runServerChecks(ctx, pool, true)
		synctest.Wait()
		if c.Result() != "" || calls.Load() != 0 {
			t.Fatal("network check ran automatically")
		}
		for i := int32(1); i <= 2; i++ {
			if !c.Request() {
				t.Fatal("check rejected")
			}
			synctest.Wait()
			if got := c.Result(); got != "1 HTTP 502 · 2 not ready · 3 HTTP 403" || calls.Load() != i {
				t.Fatalf("result %q, calls %d", got, calls.Load())
			}
		}
		if d.Snapshot() != (DiagnosticSnapshot{}) {
			t.Fatal("server checks contaminated passive browser counters")
		}
		line := "+0.000s  Server check started\n+0.000s  Server check · 1 HTTP 502 · 2 not ready · 3 HTTP 403"
		if got := d.Timeline.String(); got != line+"\n"+line {
			t.Fatalf("unexpected active check events:\n%s", got)
		}
		cancel()
		synctest.Wait()
		if c.Request() {
			t.Fatal("check accepted after teardown")
		}
	})
}

func TestServerCheckTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var c ServerCheck
		var dials atomic.Int32
		dialTimeout := checkPeer(func(ctx context.Context, _ uint16) (net.Conn, error) {
			dials.Add(1)
			<-ctx.Done()
			return nil, ctx.Err()
		})
		writeTimeout := checkPeer(func(ctx context.Context, _ uint16) (net.Conn, error) {
			client, server := net.Pipe()
			context.AfterFunc(t.Context(), func() { server.Close() })
			return client, nil
		})
		pool := &peerPool{slots: []Peer{dialTimeout, writeTimeout, proxyReply(t, ""), proxyReply(t, "HTTP/1.1 200\r\n")}}
		go runServerChecks(WithServerCheck(ctx, &c), pool, false)
		synctest.Wait()
		if !c.Request() {
			t.Fatal("first request rejected")
		}
		synctest.Wait()
		if c.Result() != "Checking…" || c.Request() {
			t.Fatal("did not deduplicate active request")
		}
		// A blocked check must not hold the peer pool or delay another peer.
		pool.set(0, nil)
		synctest.Sleep(checkTimeout + time.Millisecond)
		synctest.Wait()
		if got := c.Result(); got != "1 dial timeout · 2 write timeout · 3 reply timeout · 4 proxy headers timeout" || dials.Load() != 1 {
			t.Fatalf("got %q, dials %d", got, dials.Load())
		}
	})
}

func TestServerCheckCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var c ServerCheck
		ctx, cancel := context.WithCancel(WithServerCheck(t.Context(), &c))
		pool := &peerPool{slots: []Peer{proxyReply(t, "")}}
		go runServerChecks(ctx, pool, false)
		synctest.Wait()
		if !c.Request() {
			t.Fatal("check rejected")
		}
		synctest.Wait()
		cancel()
		synctest.Wait()
		if c.Request() || c.Result() != "Canceled" {
			t.Fatalf("check still active after route change: %q", c.Result())
		}
	})
}

func TestServerCheckSafeResults(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var absent *ServerCheck
		runServerChecks(WithServerCheck(t.Context(), absent), nil, false)
		if absent.Request() || absent.Result() != "" || checkRemoteServers(t.Context(), nil, false) != "No remote servers" {
			t.Fatal("unexpected nil behavior")
		}
		if got := checkRemoteServers(t.Context(), &peerPool{slots: []Peer{nil}}, true); got != "No remote servers" {
			t.Fatalf("home-only result %q", got)
		}
		bad := checkPeer(func(context.Context, uint16) (net.Conn, error) {
			return nil, errors.New("private error text")
		})
		pool := &peerPool{slots: []Peer{
			bad,
			proxyReply(t, "HTTP/1.1 200X sensitive\r\n"),
			proxyReply(t, "HTTP/1.1 200 "+strings.Repeat("x", 1024)+"\r\n"),
			proxyReply(t, "HTTP/1.1 407 private\r\nProxy-Authenticate: private\r\n\r\n"),
		}}
		if got := checkRemoteServers(t.Context(), pool, false); got != "1 dial failed · 2 invalid reply · 3 reply failed · 4 HTTP 407" {
			t.Fatalf("unexpected result %q", got)
		}
		pool.slots = []Peer{
			proxyReply(t, "HTTP/1.1 200 OK\n"),
			proxyReply(t, "HTTP/1.1 200\rprivate\r\n"),
			proxyReply(t, "HTTP/1.1 999 private\r\n"),
		}
		if got := checkRemoteServers(t.Context(), pool, false); got != "1 invalid reply · 2 invalid reply · 3 invalid reply" {
			t.Fatalf("accepted invalid status %q", got)
		}
	})
}

// Test only. The generated certificate is trusted solely by a single
// in-memory client, without binding a socket or altering system trust.
func checkCertificate(t *testing.T, name string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, roots
}

func checkTLSPeer(t *testing.T, cert tls.Certificate, reply string, expectRejected bool) Peer {
	t.Helper()
	return checkPeer(func(ctx context.Context, port uint16) (net.Conn, error) {
		if port != 4750 {
			t.Errorf("unexpected proxy port %d", port)
		}
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			expect := func(conn net.Conn, want string) {
				buf := make([]byte, len(want))
				if _, err := io.ReadFull(conn, buf); err != nil || string(buf) != want {
					t.Error("incorrect fixed check request")
				}
			}
			expect(server, "CONNECT example.org:443 HTTP/1.1\r\nHost: example.org:443\r\n\r\n")
			io.WriteString(server, "HTTP/1.1 200 Connection Established\r\nX-Test: private\r\n\r\n")
			secure := tls.Server(server, &tls.Config{Certificates: []tls.Certificate{cert}})
			if err := secure.HandshakeContext(ctx); err != nil {
				if !expectRejected {
					t.Errorf("unexpected TLS handshake failure: %v", err)
				}
				return
			}
			if expectRejected || secure.ConnectionState().ServerName != "example.org" {
				t.Error("destination certificate or hostname check failed")
				return
			}
			expect(secure, "GET / HTTP/1.1\r\nHost: example.org\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")
			if reply == "" {
				<-ctx.Done()
				return
			}
			io.WriteString(secure, reply)
		}()
		return client, nil
	})
}

func TestServerCheckHTTPS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cert, roots := checkCertificate(t, "example.org")
		wrongName, wrongRoots := checkCertificate(t, "private.invalid")
		ctx, cancel := context.WithTimeout(t.Context(), checkTimeout)
		defer cancel()
		for _, tc := range []struct{ reply, want string }{
			{"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nSet-Cookie: private\r\n\r\nprivate", "HTTPS 200 (7 B)"},
			{"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nprivate\r\n0\r\n\r\n", "HTTPS 200 (7 B)"},
			{"HTTP/1.1 302 private\r\nLocation: https://private.invalid/\r\nContent-Length: 0\r\n\r\n", "HTTPS 302 (0 B)"},
			{"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\nprivate", "HTTPS body failed"},
			{"HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n", "HTTPS body too large"},
			{"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + strings.Repeat("x", checkBodyMax+1), "HTTPS body too large"},
			{"HTTP/1.1 200 OK\r\nX-Test: " + strings.Repeat("x", checkHeaderMax) + "\r\n\r\n", "HTTPS response failed"},
			{"private error\r\n", "HTTPS response failed"},
		} {
			if got := checkRemoteServer(ctx, checkTLSPeer(t, cert, tc.reply, false), roots); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		}
		for _, tc := range []struct {
			cert  tls.Certificate
			trust *x509.CertPool
		}{{cert, x509.NewCertPool()}, {wrongName, wrongRoots}} {
			if got := checkRemoteServer(ctx, checkTLSPeer(t, tc.cert, "", true), tc.trust); got != "TLS certificate failed" {
				t.Fatalf("incorrect certificate failure result %q", got)
			}
		}
		if got := checkRemoteServer(ctx, checkTLSPeer(t, cert, "", false), roots); got != "HTTPS response timeout" {
			t.Fatalf("incorrect stall result %q", got)
		}
	})
}

func TestServerCheckCancelDuringHTTPS(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cert, roots := checkCertificate(t, "example.org")
		ctx, cancel := context.WithTimeout(t.Context(), checkTimeout)
		defer cancel()
		start := time.Now()
		result := make(chan string, 1)
		peer := checkTLSPeer(t, cert, "", false)
		go func() { result <- checkRemoteServer(ctx, peer, roots) }()
		synctest.Wait()
		cancel()
		if got := <-result; got != "HTTPS response failed" || time.Since(start) != 0 {
			t.Fatalf("teardown did not cancel blocked HTTPS read immediately: %q", got)
		}
	})
}
