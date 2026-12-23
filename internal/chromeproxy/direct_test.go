package chromeproxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Deterministic, single-threaded HTTP exchanges. No system DNS or sockets.
type directBuffer struct {
	net.Conn
	in  *strings.Reader
	out bytes.Buffer
}

func directInput(s string) *directBuffer            { return &directBuffer{in: strings.NewReader(s)} }
func (c *directBuffer) Read(b []byte) (int, error)  { return c.in.Read(b) }
func (c *directBuffer) Write(b []byte) (int, error) { return c.out.Write(b) }
func (c *directBuffer) Close() error                { return nil }
func (c *directBuffer) SetDeadline(time.Time) error { return nil }

func TestDirectHTTP(t *testing.T) {
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		t.Run(method, func(t *testing.T) {
			body, cl := "", ""
			if method != "GET" && method != "HEAD" {
				body, cl = "abc", "Content-Length: 3\r\n"
			}
			client := directInput(method + " http://www.example.org:80/p?q=1 HTTP/1.1\r\n" +
				"Host: www.example.org:80\r\nProxy-Authorization: private\r\n" +
				"Connection: X-Hop, Proxy-Connection\r\nX-Hop: private\r\n" +
				"Proxy-Connection: X-Hop2\r\nX-Hop2: private\r\nUser-Agent: fixture\r\n" +
				cl + "\r\n" + body + "GET /second HTTP/1.1\r\nHost: www.example.org\r\n\r\n")
			server := directInput("HTTP/1.1 200 OK\r\nConnection: close, X-Hop\r\nX-Hop: private\r\n" +
				"Proxy-Authenticate: private\r\nContent-Length: 3\r\n\r\nyes")
			var order []string
			p := directProxy{
				lookup: func(ctx context.Context, network, name string) ([]netip.Addr, error) {
					if network != "ip4" || name != "www.example.org." || len(order) != 1 {
						t.Fatal("unexpected or repeated DNS lookup")
					}
					order = append(order, "lookup")
					return []netip.Addr{netip.MustParseAddr("::ffff:8.8.8.8"), netip.MustParseAddr("1.1.1.1")}, nil
				},
				dial: func(ctx context.Context, network, addr string) (net.Conn, error) {
					if network != "tcp4" || addr != "8.8.8.8:80" {
						t.Fatal("dial was not pinned to a checked address")
					}
					order = append(order, "dial")
					return server, nil
				},
			}
			p.serve(t.Context(), client, func(ctx context.Context) bool {
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("verification had no deadline")
				}
				order = append(order, "verify")
				return true
			}, func() { order = append(order, "connected") })
			if strings.Join(order, ",") != "verify,lookup,verify,dial,verify,connected" {
				t.Fatalf("order %v", order)
			}
			wire := server.out.String()
			if !strings.HasPrefix(wire, method+" /p?q=1 HTTP/1.1\r\n") ||
				strings.Contains(wire, "private") || strings.Contains(wire, "second") {
				t.Fatalf("invalid upstream request %q", wire)
			}
			req, err := http.ReadRequest(bufio.NewReader(&server.out))
			if err != nil {
				t.Fatal(err)
			}
			sent, err := io.ReadAll(req.Body)
			req.Body.Close()
			if err != nil || string(sent) != body || !req.Close || req.Host != "www.example.org:80" ||
				req.UserAgent() != "fixture" {
				t.Fatal("invalid framing, headers or body")
			}
			reply := client.out.String()
			if !strings.HasPrefix(reply, "HTTP/1.1 200 ") || strings.Contains(reply, "private") ||
				strings.HasSuffix(reply, "yes") != (method != "HEAD") {
				t.Fatalf("invalid browser response %q", reply)
			}
		})
	}
}

func TestDirectRejectsInvalidTargetsAndFraming(t *testing.T) {
	const request = "GET http://www.example.org/ HTTP/1.1\r\nHost: www.example.org\r\n"
	bad := []string{
		"GET / HTTP/1.1\r\nHost: www.example.org\r\n",
		"GET https://www.example.org/ HTTP/1.1\r\nHost: www.example.org\r\n",
		"GET http://user@www.example.org/ HTTP/1.1\r\nHost: www.example.org\r\n",
		"GET http://www.example.org/ HTTP/1.1\r\nHost: other.example.org\r\n",
		"GET http://www.example.org:081/ HTTP/1.1\r\nHost: www.example.org:081\r\n",
		"CONNECT www.example.org:80 HTTP/1.1\r\nHost: www.example.org:80\r\n",
		"CONNECT www.example.org:443/path HTTP/1.1\r\nHost: www.example.org:443\r\n",
		"CONNECT www.example.org:443 HTTP/1.1\r\nHost: www.example.org:443\r\nContent-Length: 1\r\n",
		"GET http://www.example.org/ HTTP/1.1\nHost: www.example.org\n",
		"TRACE http://www.example.org/ HTTP/1.1\r\nHost: www.example.org\r\n",
		request + "Content-Length: 0\r\nContent-Length: 0\r\n",
		request + "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n",
		request + "Transfer_Encoding: chunked\r\n",
		request + "Transfer-Encoding : chunked\r\n",
		request + "Host: www.example.org\r\n",
		request + "X: folded\r\n extra\r\n",
		request + "Upgrade: websocket\r\n",
		request + "Expect: 100-continue\r\n",
		request + "X: " + strings.Repeat("x", directHeaderLimit) + "\r\n",
		"POST http://www.example.org/ HTTP/1.1\r\nHost: www.example.org\r\nContent-Length: 16777217\r\n",
	}
	for _, host := range []string{"localhost", "localhost.localdomain", "router.lan", "metadata.google.internal",
		"device.local", "www.example.org.", "bad..name.org", "-bad.example.org", "[::1]", "[::ffff:127.0.0.1]",
		"2130706433", "010.1.2.3", "127.1", "0x7f000001", "0x7f.0.0.1", "127.0.0.1", "169.254.169.254", "198.18.47.50"} {
		bad = append(bad, "CONNECT "+host+":443 HTTP/1.1\r\nHost: "+host+":443\r\n")
	}
	for i, packet := range bad {
		client := directInput(packet + "\r\n")
		// No dialer or resolver is available to these requests.
		directProxy{}.serve(t.Context(), client, func(context.Context) bool { return true }, nil)
		if !strings.HasPrefix(client.out.String(), "HTTP/1.1 4") {
			t.Fatalf("request %d accepted", i)
		}
	}
}

func TestDirectRechecksBeforeDNS(t *testing.T) {
	client := directInput("CONNECT www.example.org:443 HTTP/1.1\r\nHost: www.example.org:443\r\n\r\n")
	var lookups, checks int
	p := directProxy{lookup: func(context.Context, string, string) ([]netip.Addr, error) {
		lookups++
		return nil, errors.New("unexpected DNS lookup")
	}}
	p.serve(t.Context(), client, func(context.Context) bool {
		checks++
		return false
	}, nil)
	if lookups != 0 || checks != 1 || !strings.HasPrefix(client.out.String(), "HTTP/1.1 403") {
		t.Fatalf("expired proof: lookups %d, checks %d, response %q", lookups, checks, client.out.String())
	}
}

func TestDirectRejectsMixedDNS(t *testing.T) {
	for _, bad := range []string{
		"0.1.2.3", "10.0.0.1", "100.100.100.200", "127.0.0.1", "168.63.129.16",
		"169.254.169.254", "172.31.0.1", "192.0.0.1", "192.0.2.1", "192.31.196.1",
		"192.52.193.1", "192.88.99.1", "192.168.240.42", "192.175.48.1", "198.18.47.50",
		"198.51.100.1", "203.0.113.1", "224.1.2.3", "240.0.0.1", "255.255.255.255",
		"::ffff:169.254.169.254", "64:ff9b::a00:1", "2606:4700:4700::1111",
	} {
		client := directInput("GET http://www.example.org/ HTTP/1.1\r\nHost: www.example.org\r\n\r\n")
		p := directProxy{lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr(bad)}, nil
		}}
		p.serve(t.Context(), client, func(context.Context) bool { return true }, nil)
		if !strings.HasPrefix(client.out.String(), "HTTP/1.1 403") {
			t.Fatalf("accepted mixed answer containing %s", bad)
		}
	}
}

func TestDirectNoReplay(t *testing.T) {
	const req = "GET http://1.1.1.1/ HTTP/1.1\r\nHost: 1.1.1.1\r\n\r\n"
	for _, test := range []struct {
		mode, upstream, code string
		dials, checks, count int
	}{
		{"before", "", "403", 0, 2, 0},
		{"dial", "", "502", 1, 2, 0},
		{"after", "", "403", 1, 3, 0},
		{"denied", "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", "403", 1, 3, 1},
		{"redirect", "HTTP/1.1 302 Found\r\nLocation: http://localhost/\r\nContent-Length: 0\r\n\r\n", "302", 1, 3, 1},
		{"upgrade", "HTTP/1.1 101 Switching Protocols\r\n\r\n", "502", 1, 3, 1},
		{"ambiguous", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n", "502", 1, 3, 1},
		{"oversize", "HTTP/1.1 200 OK\r\nTest: " + strings.Repeat("x", directHeaderLimit) + "\r\n\r\n", "502", 1, 3, 1},
	} {
		t.Run(test.mode, func(t *testing.T) {
			client, server := directInput(req), directInput(test.upstream)
			var dials, checks, count int
			p := directProxy{dial: func(context.Context, string, string) (net.Conn, error) {
				dials++
				if test.mode == "dial" {
					return nil, errors.New("offline")
				}
				return server, nil
			}}
			p.serve(t.Context(), client, func(context.Context) bool {
				checks++
				return !(test.mode == "before" && checks == 2 || test.mode == "after" && checks == 3)
			}, func() { count++ })
			if dials != test.dials || checks != test.checks || count != test.count ||
				server.out.Len() > 0 && count == 0 || !strings.HasPrefix(client.out.String(), "HTTP/1.1 "+test.code) {
				t.Fatalf("dials %d checks %d count %d upstream bytes %d response %q", dials, checks, count, server.out.Len(), client.out.String())
			}
		})
	}
}

func TestDirectChunkedResponse(t *testing.T) {
	client := directInput("GET http://1.1.1.1/ HTTP/1.1\r\nHost: 1.1.1.1\r\n\r\n")
	server := directInput("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Info\r\n\r\n" +
		"3\r\nyes\r\n0\r\nX-Info: private\r\n\r\nHTTP/1.1 200 OK\r\n\r\nsecond")
	p := directProxy{dial: func(context.Context, string, string) (net.Conn, error) { return server, nil }}
	p.serve(t.Context(), client, func(context.Context) bool { return true }, nil)
	if strings.Contains(client.out.String(), "private") || strings.Contains(client.out.String(), "second") {
		t.Fatal("trailer or unexpected second response forwarded")
	}
	resp, err := http.ReadResponse(bufio.NewReader(&client.out), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != "yes" || !resp.Close {
		t.Fatal("invalid re-encoded response")
	}
}

func TestDirectCanceledAfterDial(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client := directInput("CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\n\r\nopaque")
	server := directInput("")
	p := directProxy{dial: func(context.Context, string, string) (net.Conn, error) {
		cancel()
		return server, nil
	}}
	p.serve(ctx, client, func(context.Context) bool { return true }, func() { t.Fatal("counted a canceled connection") })
	if strings.Contains(client.out.String(), "200") || server.out.Len() != 0 {
		t.Fatal("forwarded bytes after cancellation")
	}
}

func TestDirectConnectCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	browser, client := net.Pipe()
	defer browser.Close()
	server, origin := net.Pipe()
	defer origin.Close()
	end := time.Now().Add(3 * time.Second)
	browser.SetDeadline(end)
	origin.SetDeadline(end)
	p := directProxy{dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		if network != "tcp4" || address != "1.1.1.1:443" {
			return nil, errors.New("wrong endpoint")
		}
		return server, nil
	}}
	var connected atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.serve(ctx, client, func(context.Context) bool { return true }, func() { connected.Add(1) })
	}()
	const handshake = "opaque-tls-data"
	if _, err := io.WriteString(browser, "CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\nProxy-Connection: keep-alive\r\n\r\n"+handshake); err != nil {
		t.Fatal(err)
	}
	expect := func(c net.Conn, want string) {
		t.Helper()
		b := make([]byte, len(want))
		if _, err := io.ReadFull(c, b); err != nil || string(b) != want {
			t.Fatalf("got %q, %v", b, err)
		}
	}
	expect(browser, "HTTP/1.1 200 Connection Established\r\n\r\n")
	expect(origin, handshake)
	if _, err := io.WriteString(origin, "reply"); err != nil {
		t.Fatal(err)
	}
	expect(browser, "reply")
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("revoked CONNECT stayed open")
	}
	if connected.Load() != 1 {
		t.Fatal("connection counted incorrectly")
	}
	for _, c := range []net.Conn{browser, origin} {
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatalf("wanted closed stream, got %v", err)
		}
	}
}
