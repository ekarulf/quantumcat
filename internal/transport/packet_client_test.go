package transport

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/proxy"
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

// The independent test stack stands in for the phone's TCP/IP stack. Its
// tun.Device supports vector writes. A batch size > 1 also selects the
// larger DERP receive slab in the pinned wireguard-go on Apple platforms.
type packetTestTUN struct{ tun.Device }

func (packetTestTUN) BatchSize() int { return 2 }

// Exercise the packet API against the normal userspace server. No system
// tunnel, routes, real peer keys, external service or public relay required.
func TestPacketClientToUserspaceServer(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	body := bytes.Repeat([]byte("quantumcat"), 4096)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(body)
	}))
	defer target.Close()
	allowed := target.Listener.Addr().String()
	relay := derpserver.New(key.NewNode(), t.Logf)
	httpRelay := httptest.NewTLSServer(derpserver.Handler(relay))
	defer httpRelay.Close()
	defer relay.Close()
	stun, closeSTUN := stuntest.ServeWithPacketListener(t, nettype.Std{})
	defer closeSTUN()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	si, err := software.Generate()
	must(err)
	ci, err := software.Generate()
	must(err)
	sp, err := si.PublicKey(ctx)
	must(err)
	cp, err := ci.PublicKey(ctx)
	must(err)
	server := Server(si, sp, key.NewNode(), func(yield func(protocol.PeerID, []byte) bool) {
		yield(protocol.ID(cp), cp)
	})
	server.Logf = t.Logf
	server.Region = &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "test1", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		DERPPort: httpRelay.Listener.Addr().(*net.TCPAddr).Port, STUNPort: stun.Port,
		STUNTestIP: "127.0.0.1", InsecureForTests: true,
	}}}
	// Mirror qcat serve --tcp 18080=<target>, including port 1 SOCKS.
	server.ServedTCPPorts = []filter.PortRange{{First: 1, Last: 1}, {First: 18080, Last: 18080}}
	var denied atomic.Bool
	server.OnTCP = func(port uint16) func(net.Conn) {
		switch port {
		case 1:
			return func(c net.Conn) {
				proxy.Serve(c, func(addr string) bool {
					if addr == allowed {
						return true
					}
					denied.Store(true)
					return false
				})
			}
		case 18080:
			return func(c net.Conn) {
				defer c.Close()
				out, err := net.DialTimeout("tcp", allowed, 3*time.Second)
				if err != nil {
					return
				}
				defer out.Close()
				tailcat.ProxyConns(c, out)
			}
		}
		return nil
	}
	must(server.Start())
	defer server.Close()
	c, err := Client(ci, software.NewKEM, sp, server.TailcatAddr())
	must(err)
	defer c.Close()
	c.Logf = t.Logf
	local := tailcat.NodeAddress(c.PublicKey())
	dev, phone, err := netstack.CreateNetTUN([]netip.Addr{local}, nil, 1280)
	must(err)
	c.PacketDevice = packetTestTUN{dev}
	_, err = c.Ping(ctx)
	must(err)
	must(c.Probe(ctx))
	dial := func(port uint16) net.Conn {
		t.Helper()
		stream, err := phone.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(server.Addr(), port))
		must(err)
		return stream
	}
	fetch := func(conn net.Conn) {
		t.Helper()
		must(conn.SetDeadline(time.Now().Add(5 * time.Second)))
		_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: test\r\n\r\n")
		must(err)
		reply, err := http.ReadResponse(bufio.NewReader(conn), nil)
		must(err)
		defer reply.Body.Close()
		got, err := io.ReadAll(reply.Body)
		must(err)
		if reply.StatusCode != 200 || !bytes.Equal(got, body) {
			t.Fatal("HTTP response mismatch")
		}
	}
	direct := dial(18080)
	defer direct.Close()
	fetch(direct)
	must(c.Renew(ctx))
	must(c.Probe(ctx))
	fetch(direct)
	t.Logf("published TCP: %d bytes verified twice on one connection across renewal", len(body))
	proxied, err := proxy.Dial(ctx, dial(1), allowed)
	must(err)
	defer proxied.Close()
	fetch(proxied)
	// The alternative target is a live listener at a different port.
	if conn, err := proxy.Dial(ctx, dial(1), httpRelay.Listener.Addr().String()); err == nil {
		conn.Close()
		t.Fatal("unexpected SOCKS success")
	} else if !denied.Load() {
		t.Fatalf("SOCKS failed before checking the allowlist: %v", err)
	}
	t.Log("SOCKS5: allowed request succeeded and unlisted target rejected")
	short, stop := context.WithTimeout(ctx, 750*time.Millisecond)
	defer stop()
	if conn, err := phone.DialContextTCPAddrPort(short, netip.AddrPortFrom(server.Addr(), 18081)); err == nil {
		conn.Close()
		t.Fatal("unpublished port accepted")
	}
	fetch(direct)
	t.Log("unpublished port did not connect, published TCP still healthy")
	if !server.DisconnectClient(c.PublicKey()) {
		t.Fatal("expected active client on server")
	}
	offline, done := context.WithTimeout(ctx, 500*time.Millisecond)
	defer done()
	if c.Probe(offline) == nil {
		t.Fatal("encrypted probe succeeded after disconnect")
	}
	t.Log("server disconnect removed the encrypted path")
}
