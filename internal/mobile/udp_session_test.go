package mobile

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/proxy"
	"github.com/ekarulf/quantumcat/internal/transport"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/filter"
)

func TestSessionPublishedUDP(t *testing.T) {
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	check(t, err)
	t.Cleanup(func() { echo.Close() })

	relay := derpserver.New(key.NewNode(), t.Logf)
	https := httptest.NewTLSServer(derpserver.Handler(relay))
	t.Cleanup(func() { relay.Close(); https.Close() })
	stun, stopSTUN := stuntest.Serve(t)
	t.Cleanup(stopSTUN)

	si, sp := testIdentity(t)
	ci, cp := testIdentity(t)
	server := transport.Server(si, sp, key.NewNode(), func(yield func(protocol.PeerID, []byte) bool) {
		yield(protocol.ID(cp), cp)
	})
	server.Region = &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "test", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		DERPPort: https.Listener.Addr().(*net.TCPAddr).Port, STUNPort: stun.Port,
		STUNTestIP: "127.0.0.1", InsecureForTests: true,
	}}}
	// Use the CLI's existing framed service, with a different target port.
	const port = 60001
	server.OnUDP, err = proxy.UDPServices(t.Context(), map[uint16]string{port: echo.LocalAddr().String()})
	check(t, err)
	server.ServedUDPPorts = []filter.PortRange{{First: port, Last: port}}
	check(t, server.Start())
	t.Cleanup(func() { server.Close() })

	path := filepath.Join(t.TempDir(), "home.qpeer")
	peerID := protocol.ID(sp).String()
	check(t, config.WriteNew(path, config.Peer{Version: config.PeerVersion, Name: "home",
		PeerID: peerID, PublicKey: sp, Endpoint: server.TailcatAddr()}))
	s, err := New(ci, software.NewKEM, path, peerID, protocol.ID(cp).String())
	check(t, err)
	t.Cleanup(s.Close)
	check(t, s.Start())
	phone, _ := attachPhone(t, s)

	// Both phone sockets target one IPv6 service. No qcat framing or packet
	// translation happens in the test's phone stack or the loopback echo.
	dst := netip.AddrPortFrom(server.Addr(), port)
	var clients [2]net.Conn
	for i := range clients {
		c, err := phone.DialUDPAddrPort(netip.AddrPort{}, dst)
		check(t, err)
		defer c.Close()
		clients[i] = c
	}

	var sources [2]netip.AddrPort
	var buf [ReceiveMTU]byte
	// Include an empty opener, odd checksum lengths, the QUD1 chunk boundary,
	// and a full 1280-byte IPv6 packet (1232 bytes of payload).
	for _, size := range []int{0, 1, 17, 1056, 1057, 1200, 1232} {
		if size == 1057 {
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			check(t, s.client.Renew(ctx))
			check(t, s.client.Probe(ctx))
			cancel()
		}
		want := [2][]byte{bytes.Repeat([]byte{0xa1}, size), bytes.Repeat([]byte{0xb2}, max(1, size))}
		deadline := time.Now().Add(5 * time.Second)
		check(t, echo.SetDeadline(deadline))
		for i, c := range clients {
			check(t, c.SetDeadline(deadline))
			n, err := c.Write(want[i])
			check(t, err)
			if n != len(want[i]) {
				t.Fatalf("phone %d wrote %d of %d bytes", i, n, len(want[i]))
			}
		}

		// Observe both outbound datagrams before echoing either one. A shared
		// remote socket or a changed mapping after renewal must fail the test.
		var seen [2]bool
		for range clients {
			n, src, err := echo.ReadFromUDPAddrPort(buf[:])
			if err != nil {
				t.Fatalf("echo read at size %d (seen %v): %v", size, seen, err)
			}
			i := 0
			if bytes.Equal(buf[:n], want[1]) {
				i = 1
			}
			if seen[i] || !bytes.Equal(buf[:n], want[i]) {
				t.Fatalf("duplicate or corrupted datagram at size %d, got %d bytes", size, n)
			}
			seen[i] = true
			if sources[i].IsValid() && sources[i] != src {
				t.Fatalf("phone %d changed remote socket from %v to %v", i, sources[i], src)
			}
			sources[i] = src
		}
		if sources[0] == sources[1] {
			t.Fatal("two phone sources shared one remote UDP socket")
		}
		// Like an IPv4 Mosh server, answer a one-byte request with a
		// full screen update that needs 1300 bytes on the IPv6 side.
		if size == 1 {
			want[0] = bytes.Repeat([]byte{0xa1}, 1252)
		}
		for _, i := range []int{1, 0} {
			_, err := echo.WriteToUDPAddrPort(want[i], sources[i])
			check(t, err)
		}
		for i, c := range clients {
			n, err := c.Read(buf[:])
			if err != nil || !bytes.Equal(buf[:n], want[i]) {
				t.Fatalf("phone %d wanted %d echoed bytes, got %d: %v", i, len(want[i]), n, err)
			}
		}
	}

	denied, err := phone.DialUDPAddrPort(netip.AddrPort{}, netip.AddrPortFrom(server.Addr(), port+1))
	check(t, err)
	defer denied.Close()
	check(t, echo.SetReadDeadline(time.Now().Add(300*time.Millisecond)))
	_, err = denied.Write([]byte("unpublished"))
	check(t, err)
	if _, _, err = echo.ReadFromUDPAddrPort(buf[:]); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected no delivery from an unpublished port, got %v", err)
	}
}
