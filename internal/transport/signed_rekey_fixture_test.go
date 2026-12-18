package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/proxy"
	"github.com/tailscale/tailcat"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/filter"
)

// stuntest asks for ":0". Keep even the discovery listener on loopback.
type loopbackSTUN struct{}

func (loopbackSTUN) ListenPacket(ctx context.Context, _, _ string) (net.PacketConn, error) {
	return new(net.ListenConfig).ListenPacket(ctx, "udp4", "127.0.0.1:0")
}

type signedFixture struct {
	server    config.Peer
	target    string
	stopRelay func()

	mu          sync.Mutex
	phase       string
	trace       []string
	finish, ack []byte
	seen        map[[32]byte]bool
}

func newSignedFixture(t *testing.T, client config.Peer) *signedFixture {
	t.Helper()
	if err := client.Validate(); err != nil {
		t.Fatal(err)
	}
	echo, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()

	quiet := func(string, ...any) {}
	stun, stopSTUN := stuntest.ServeWithPacketListener(t, loopbackSTUN{})
	relay := derpserver.New(key.NewNode(), quiet)
	https := httptest.NewTLSServer(derpserver.Handler(relay))
	address := https.Listener.Addr()
	stop := sync.OnceFunc(func() {
		https.Close() // Refuse reconnects before closing the hijacked DERP connections.
		if err := relay.Close(); err != nil {
			t.Error(err)
		}
		stopSTUN()
	})
	t.Cleanup(stop)
	f := &signedFixture{target: echo.Addr().String(), seen: make(map[[32]byte]bool)}
	f.stopRelay = func() {
		stop()
		conn, err := net.DialTimeout("tcp", address.String(), time.Second)
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, syscall.ECONNREFUSED) {
			t.Fatalf("expected DERP connection refusal, got %v", err)
		}
	}
	id, err := software.Generate()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.Destroy)
	pub, err := id.PublicKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	s := serverWithLifetime(id, pub, key.NewNode(), func(yield func(protocol.PeerID, []byte) bool) {
		yield(protocol.ID(client.PublicKey), client.PublicKey)
	}, 35*time.Second)
	s.Logf = quiet
	s.Region = &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "test", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		DERPPort: address.(*net.TCPAddr).Port, STUNPort: stun.Port,
		STUNTestIP: "127.0.0.1", InsecureForTests: true,
	}}}
	f.observe(s)
	s.ServedTCPPorts = []filter.PortRange{{First: 1, Last: 1}}
	s.OnTCP = func(port uint16) func(net.Conn) {
		if port != 1 {
			return nil
		}
		return func(c net.Conn) {
			proxy.ServeWithRenewal(c, func(dst string) bool { return dst == f.target }, f.intercept(s))
		}
	}
	if err := s.StartContext(t.Context()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	f.server = config.Peer{Version: config.PeerVersion, Name: "home", PeerID: protocol.ID(pub).String(), PublicKey: pub, Endpoint: s.TailcatAddr()}
	return f
}

// The worker has exactly two inputs. Each request from SOCKS leaves a
// marker immediately before submission. An unmarked request came from DERP.
// Only a successful Installed callback counts as a key change.
func (f *signedFixture) observe(s *tailcat.Server) {
	bootstrap := s.Bootstrap
	s.Bootstrap = func(src key.NodePublic, frame []byte) ([]byte, *tailcat.AuthenticatedPeer) {
		reply, peer := bootstrap(src, frame)
		f.mu.Lock()
		defer f.mu.Unlock()
		kind, _, _ := protocol.Parse(frame)
		switch {
		case kind == protocol.ClientHello:
			f.trace = append(f.trace, "hello")
		case peer == nil && f.ack != nil && bytes.Equal(frame, f.finish) && bytes.Equal(reply, f.ack):
			f.trace = append(f.trace, "cached")
		default:
			f.trace = append(f.trace, "finish")
		}
		if peer != nil {
			hash, install := sha256.Sum256(peer.PSK[:]), peer.Installed
			peer.Installed = func(ok bool) {
				install(ok)
				f.mu.Lock()
				defer f.mu.Unlock()
				if !ok || f.seen[hash] {
					f.trace = append(f.trace, "failed-or-duplicate")
					return
				}
				f.seen[hash] = true
				f.trace = append(f.trace, "install")
			}
		}
		return reply, peer
	}
}

func (f *signedFixture) intercept(s *tailcat.Server) proxy.OpenRenewal {
	return func(remote net.Addr) (func([]byte) []byte, func(), bool) {
		f.mu.Lock()
		if f.phase == "refuse" || f.ack != nil {
			f.trace = append(f.trace, "refuse")
			f.mu.Unlock()
			return nil, nil, false
		}
		f.mu.Unlock()
		exchange, release, ok := s.OpenRenewal(remote)
		if !ok {
			return nil, nil, false
		}
		return func(frame []byte) []byte {
			f.mu.Lock()
			f.trace = append(f.trace, "SOCKS")
			f.mu.Unlock()
			reply := exchange(frame)
			f.mu.Lock()
			defer f.mu.Unlock()
			kind, _, err := protocol.Parse(reply)
			if err != nil {
				f.trace = append(f.trace, "invalid-reply")
			} else if kind == protocol.ServerAccepted && f.phase == "drop" {
				f.finish, f.ack = bytes.Clone(frame), bytes.Clone(reply)
				f.trace = append(f.trace, "drop")
				return nil // Close after commit. Only DERP can recover this ACK.
			}
			return reply
		}, release, true
	}
}

func (f *signedFixture) begin(t *testing.T, phase string) {
	t.Helper()
	if phase == "offline" {
		f.stopRelay()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.phase == "" {
		if len(f.seen) != 1 {
			t.Fatal("expected one bootstrap installation")
		}
	} else if len(f.trace) != 0 {
		t.Fatalf("unexpected exchange between renewals: %v", f.trace)
	}
	f.phase, f.trace, f.finish, f.ack = phase, nil, nil, nil
}

func (f *signedFixture) verify(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	var want string
	switch f.phase {
	case "refuse":
		want = "refuse hello finish install"
	case "drop":
		want = "SOCKS hello SOCKS finish install drop cached"
	case "healthy", "offline":
		want = "SOCKS hello SOCKS finish install"
	default:
		t.Fatalf("unknown phase %q", f.phase)
	}
	if got := strings.Join(f.trace, " "); got != want {
		t.Fatalf("%s: got %q, want %q", f.phase, got, want)
	}
	f.trace = nil
}

// Check the fixture itself without signing, installing or starting a VPN.
func TestSignedRekeyFixture(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	id, err := software.Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer id.Destroy()
	pub, err := id.PublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	f := newSignedFixture(t, config.Peer{Version: config.PeerVersion, Name: "test", PeerID: protocol.ID(pub).String(), PublicKey: pub})
	c, err := Client(id, software.NewKEM, f.server.PublicKey, f.server.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	c.Logf = func(string, ...any) {}
	defer c.Close()
	if _, err := c.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	stream, err := c.DialTCPPort(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	app, err := proxy.Dial(ctx, stream, f.target)
	if err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	for deadline := time.Now().Add(5 * time.Second); !c.IsDirect() && time.Now().Before(deadline); {
		c.RecheckDirect()
		time.Sleep(100 * time.Millisecond)
	}
	// Bootstrap plus four rapid renewals need one extra token at four/s.
	time.Sleep(300 * time.Millisecond)
	for _, phase := range []string{"refuse", "drop", "healthy", "offline"} {
		if !c.IsDirect() {
			t.Fatalf("%s: no direct route", phase)
		}
		f.begin(t, phase)
		if err := c.Renew(ctx); err != nil {
			t.Fatal(err)
		}
		if err := c.Probe(ctx); err != nil {
			t.Fatal(err)
		}
		f.verify(t)
		if err := app.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(app, phase); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(phase))
		if _, err := io.ReadFull(app, got); err != nil || string(got) != phase {
			t.Fatalf("%s: bad echo: %v", phase, err)
		}
	}
}
