package chromeproxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/transport"
	"github.com/tailscale/tailcat"
	"github.com/tailscale/wireguard-go/tun"
	"github.com/tailscale/wireguard-go/tun/netstack"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
	"tailscale.com/wgengine/filter"
)

// Supply IP packets from a second userspace stack. No system routes or VPN
// settings are touched. Both virtual addresses are reserved for documentation.
func connectStacks(t *testing.T, a, b tun.Device) func() {
	var wg sync.WaitGroup
	var closing atomic.Bool
	pump := func(from, to tun.Device) {
		defer wg.Done()
		buf := make([]byte, 65536+2*tun.ReadPacketSpacing)
		packets := make([]tun.ReadPacket, from.BatchSize())
		for {
			n, err := from.Read(buf, packets)
			if err != nil {
				return
			}
			if closing.Load() {
				continue
			}
			for _, p := range packets[:n] {
				data := buf[p.Offset : p.Offset+p.Size]
				if len(data) == 0 || data[0]>>4 != 4 {
					t.Error("expected IPv4")
					return
				}
				if _, err := to.Write([][]byte{data}, 0); err != nil && !closing.Load() {
					t.Error(err)
					return
				}
			}
		}
	}
	wg.Add(2)
	go pump(a, b)
	go pump(b, a)
	return func() { closing.Store(true); a.Close(); b.Close(); wg.Wait() }
}

type offlinePeer struct{ calls atomic.Int32 }

func TestDirectHomeRouting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, proof, _ := directGate(t)
		if !g.prove(t.Context(), nil) {
			t.Fatal("unexpected initial failure")
		}
		path := published(g)
		next := &offlinePeer{}
		var opened atomic.Int32
		open := func(ctx context.Context, peers ...Peer) net.Conn {
			c, frontend := net.Pipe()
			t.Cleanup(func() { c.Close() })
			// Supply a test network for Android's direct path precondition.
			// Only invalid and incomplete requests reach this fixture.
			go forwardWithStatus(WithAndroidNetwork(ctx, 1), frontend, peers, func() { opened.Add(1) }, streamTrace{})
			return c
		}
		// No remote dial or retry after parsing a prohibited destination.
		const req = "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n"
		browser := open(t.Context(), path, next)
		if _, err := io.WriteString(browser, req); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(browser), &http.Request{Method: "CONNECT"})
		if err != nil || resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected direct policy rejection, got %v %v", resp, err)
		}
		resp.Body.Close()
		// A partially read CONNECT must end when proof expires or the VPN stops.
		for _, stopVPN := range []bool{true, false} {
			ctx, cancel := context.WithCancel(t.Context())
			browser = open(ctx, path, next)
			if _, err := io.WriteString(browser, "CONNECT "); err != nil {
				cancel()
				t.Fatal(err)
			}
			if stopVPN {
				cancel()
			} else {
				synctest.Sleep(proofLifetime + time.Millisecond)
			}
			synctest.Wait()
			_, err := browser.Read(make([]byte, 1))
			cancel()
			if !errors.Is(err, io.EOF) || next.calls.Load() != 0 || opened.Load() != 0 {
				t.Fatalf("route loss failed to drop the incomplete request: %v", err)
			}
		}
		// A fresh connection with a stale snapshot can only reach filtered peers.
		if !g.prove(t.Context(), nil) {
			t.Fatal("could not refresh")
		}
		latest := published(g)
		proof.status.Store(nil)
		last := &offlinePeer{}
		for _, p := range []*homePath{path, latest} {
			c := open(t.Context(), p, next, last)
			if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
				t.Fatal(err)
			}
		}
		if next.calls.Load() != 2 || last.calls.Load() != 2 || opened.Load() != 0 {
			t.Fatal("unexpected failover after proof loss")
		}
	})
}

func (p *offlinePeer) DialTCPPort(_ context.Context, port uint16) (net.Conn, error) {
	p.calls.Add(1)
	return nil, errors.New("offline")
}

func TestSchoolProxy(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "local TLS endpoint")
	}))
	defer target.Close()
	relay := derpserver.New(key.NewNode(), t.Logf)
	httpRelay := httptest.NewTLSServer(derpserver.Handler(relay))
	defer httpRelay.Close()
	defer relay.Close()
	stun, closeSTUN := stuntest.ServeWithPacketListener(t, nettype.Std{})
	defer closeSTUN()
	si, err := software.Generate()
	must(err)
	ci, err := software.Generate()
	must(err)
	sp, err := si.PublicKey(ctx)
	must(err)
	cp, err := ci.PublicKey(ctx)
	must(err)
	server := transport.Server(si, sp, key.NewNode(), func(yield func(protocol.PeerID, []byte) bool) { yield(protocol.ID(cp), cp) })
	server.Region = &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "test1", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		DERPPort: httpRelay.Listener.Addr().(*net.TCPAddr).Port, STUNPort: stun.Port,
		STUNTestIP: "127.0.0.1", InsecureForTests: true,
	}}}
	// Local proxy fixture. Only one CONNECT target and one canned HTTP page.
	// All names are synthetic. No destination comes from the caller.
	server.ServedTCPPorts = []filter.PortRange{{First: Port, Last: Port}}
	server.OnTCP = func(port uint16) func(net.Conn) {
		if port != Port {
			return nil
		}
		return func(c net.Conn) {
			defer c.Close()
			c.SetDeadline(time.Now().Add(5 * time.Second))
			req, err := http.ReadRequest(bufio.NewReader(c))
			if err != nil {
				return
			}
			defer req.Body.Close()
			switch {
			case req.Method == "CONNECT" && req.Host == "example.com:443":
				upstream, err := net.DialTimeout("tcp", target.Listener.Addr().String(), time.Second)
				if err != nil {
					return
				}
				defer upstream.Close()
				io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
				tailcat.ProxyConns(c, upstream)
			case req.Method == "GET" && req.URL.String() == "http://allowed.invalid/":
				io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
			default:
				io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
			}
		}
	}
	must(server.Start())
	defer server.Close()
	t.Run("authenticated runtime", func(t *testing.T) {
		// Only this test supplies the in-process test relay directly.
		// Run must reject its deliberately insecure TLS configuration.
		peers := []config.Peer{{Version: config.PeerVersion, Name: "fixture", PeerID: protocol.ID(sp).String(), PublicKey: sp, Endpoint: server.TailcatAddr()}}
		if _, err := Describe(encode(t, peers...)); err == nil {
			t.Fatal("test relay accepted in production configuration")
		}
		ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
		defer cancel()
		var counts []int
		d := Diagnostics{Timeline: new(Timeline)}
		err := run(WithDiagnostics(ctx, &d), ci, serverList{peers: peers}, netip.MustParseAddr("192.0.2.2"), func(n int) {
			counts = append(counts, n)
			if n == 1 {
				cancel()
			}
		}, nil, waitForClose(t))
		if !errors.Is(err, context.Canceled) || !slices.Equal(counts, []int{0, 1, 0}) {
			t.Fatalf("runtime lifecycle: %v, %v", err, counts)
		}
		events := d.Timeline.String()
		if !strings.Contains(events, "Server 1 authenticated") || strings.Contains(events, "fixture") ||
			strings.Contains(events, peers[0].PeerID) || strings.Contains(events, "127.0.0.1") {
			t.Fatal("expected an authenticated server event with only the policy slot")
		}
	})
	peer, err := transport.Client(ci, software.NewKEM, sp, server.TailcatAddr())
	must(err)
	defer peer.Close()
	_, err = peer.Ping(ctx)
	must(err)
	must(peer.Probe(ctx))

	t.Run("diagnostic check over authenticated proxy", func(t *testing.T) {
		// The fixture allows example.com and denies the check's example.org.
		// Reaching this response verifies a real qcat dial and status parsing.
		pool := peerPool{slots: []Peer{slotPeer{peer, 1}}}
		if got := checkRemoteServers(ctx, &pool, false); got != "1 HTTP 403" {
			t.Fatalf("proxy diagnostic returned %q", got)
		}
	})

	t.Run("authenticated LAN proof", func(t *testing.T) {
		// Local peers can initially use the relay while discovering UDP.
		// Exercise the real proof with the selected endpoint. Loopback is
		// deliberately ineligible under the separate homeTarget policy.
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		node := server.Key.Public()
		for ctx.Err() == nil {
			entry := peer.Status().Peer[node]
			if entry == nil || entry.CurAddr == "" {
				peer.RecheckDirect()
			} else {
				attempt, stop := context.WithTimeout(ctx, proofTimeout)
				ok := checkLAN(attempt, peer, node, entry.CurAddr)
				stop()
				if ok {
					return
				}
			}
			select {
			case <-ctx.Done():
			case <-time.After(100 * time.Millisecond):
			}
		}
		t.Fatal("authenticated local peers never proved their selected UDP path")
	})

	front, err := Open(netip.MustParseAddr("192.0.2.2"))
	must(err)
	other, browser, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil, 1280)
	must(err)
	disconnect := connectStacks(t, front.Device, other)
	defer disconnect()
	var outage atomic.Int32
	first, last := &offlinePeer{}, &offlinePeer{}
	var diag Diagnostics
	done := make(chan error, 1)
	go func() {
		done <- front.Serve(WithDiagnostics(ctx, &diag), func() []Peer {
			switch outage.Load() {
			case 1:
				return nil
			case 2:
				return []Peer{first, last}
			}
			return []Peer{first, peer, last}
		})
	}()
	defer func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("stop: %v", err)
		}
		if s := diag.Snapshot(); s.Accepted != 7 || s.NoPeer != 1 || s.Busy != 0 ||
			s.Opened != 5 || s.Sent != 5 || s.Received != 5 || s.LastStatus != 200 {
			t.Errorf("HTTP, CONNECT, denial, outage, recovery and cancellation: %+v", s)
		}
	}()
	proxyURL, err := url.Parse("http://192.0.2.2:4750")
	must(err)
	tr := target.Client().Transport.(*http.Transport).Clone()
	tr.DisableKeepAlives = true
	tr.Proxy = http.ProxyURL(proxyURL)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr != proxyURL.Host {
			return nil, errors.New("unexpected dial")
		}
		return browser.DialContextTCPAddrPort(ctx, netip.MustParseAddrPort(addr))
	}
	client := http.Client{Transport: tr, Timeout: 5 * time.Second}
	check := func(uri string, status int, body string) {
		t.Helper()
		resp, err := client.Get(uri)
		must(err)
		defer resp.Body.Close()
		data, err := io.ReadAll(resp.Body)
		must(err)
		if resp.StatusCode != status || string(data) != body {
			t.Fatalf("got %d %q", resp.StatusCode, data)
		}
	}
	check("http://allowed.invalid/", 200, "OK")
	check("https://example.com/", 200, "local TLS endpoint")
	check("http://denied.invalid/", 403, "")
	if first.calls.Load() != 3 || last.calls.Load() != 0 {
		t.Fatal("bad failover or denial retried")
	}
	t.Log("IPv4 via qcat: HTTP and HTTPS CONNECT passed, first peer offline, proxy denial preserved")
	for _, mode := range []int32{1, 2} {
		outage.Store(mode)
		if resp, err := client.Get("http://allowed.invalid/"); err == nil {
			resp.Body.Close()
			t.Fatal("request succeeded without any proxy")
		}
	}
	if first.calls.Load() != 4 || last.calls.Load() != 1 {
		t.Fatal("did not try both offline peers")
	}
	outage.Store(0)
	check("http://allowed.invalid/", 200, "OK")
	short, stop := context.WithTimeout(ctx, 400*time.Millisecond)
	defer stop()
	if c, err := browser.DialContextTCPAddrPort(short, netip.MustParseAddrPort("192.0.2.2:22")); err == nil {
		c.Close()
		t.Fatal("unexpected service exposed")
	}
	t.Log("Empty and offline peer sets blocked requests, recovery succeeded, unrelated port refused")

	// Keep an HTTPS tunnel open, then simulate the service retiring a
	// network. The existing connection must end before the peer timeout.
	conn, err := tr.DialContext(ctx, "tcp", proxyURL.Host)
	must(err)
	defer conn.Close()
	must(conn.SetDeadline(time.Now().Add(2 * time.Second)))
	_, err = io.WriteString(conn, "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
	must(err)
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, &http.Request{Method: "CONNECT"})
	must(err)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatal("expected open tunnel")
	}
	cancel()
	if _, err := reader.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected EOF after cancellation, got %v", err)
	}
	t.Log("Cancellation closed the existing CONNECT tunnel")
}
