package mobile

import (
	"bytes"
	"context"
	"errors"
	"io"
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
	"github.com/ekarulf/quantumcat/internal/transport"
	"github.com/tailscale/wireguard-go/tun"
	"github.com/tailscale/wireguard-go/tun/netstack"
	"tailscale.com/derp/derpserver"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/filter"
)

func TestMain(m *testing.M) {
	allowLoopbackTestRelay = true
	// Keep the integration test independent of captive portals and public relays.
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
	os.Exit(m.Run())
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func testIdentity(t *testing.T) (*software.Identity, []byte) {
	t.Helper()
	id, err := software.Generate()
	check(t, err)
	t.Cleanup(id.Destroy)
	public, err := id.PublicKey(t.Context())
	check(t, err)
	return id, public
}

// Model the phone's TCP stack on the far side of the same packet boundary
// that Swift uses. Do not attach this stack directly to the WireGuard engine.
func attachPhone(t *testing.T, s *Session) (*netstack.Net, <-chan struct{}) {
	t.Helper()
	addr := netip.MustParseAddr(s.LocalAddress)
	dev, phone, err := netstack.CreateNetTUN([]netip.Addr{addr}, nil, MTU)
	check(t, err)
	outbound, inbound := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(outbound)
		slab := make([]byte, MTU+2*tun.ReadPacketSpacing)
		var packets [1]tun.ReadPacket
		for {
			n, err := dev.Read(slab, packets[:])
			if err != nil {
				if !errors.Is(err, os.ErrClosed) {
					t.Errorf("phone read: %v", err)
				}
				return
			}
			for _, p := range packets[:n] {
				s.Send(slab[p.Offset : p.Offset+p.Size])
			}
		}
	}()
	go func() {
		defer close(inbound)
		buf := make([]byte, ReceiveMTU)
		for {
			n := s.Receive(buf)
			if n == 0 {
				return
			}
			if _, err := dev.Write([][]byte{buf[:n]}, 0); err != nil {
				t.Errorf("phone write: %v", err)
				return
			}
		}
	}()
	t.Cleanup(func() {
		s.Close()
		<-inbound
		dev.Close()
		<-outbound
	})
	return phone, inbound
}

func TestSessionPublishedTCPAndUnpair(t *testing.T) {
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
	const port = 2222
	server.ServedTCPPorts = []filter.PortRange{{First: port, Last: port}}
	server.OnTCP = func(p uint16) func(net.Conn) {
		if p != port {
			return nil
		}
		return func(c net.Conn) { defer c.Close(); io.Copy(c, c) }
	}
	check(t, server.Start())
	t.Cleanup(func() { server.Close() })

	path := filepath.Join(t.TempDir(), "home.qpeer")
	peerID := protocol.ID(sp).String()
	check(t, config.WriteNew(path, config.Peer{Version: config.PeerVersion, Name: "home",
		PeerID: peerID, PublicKey: sp, Endpoint: server.TailcatAddr()}))
	s, err := New(ci, software.NewKEM, path, peerID, protocol.ID(cp).String())
	check(t, err)
	t.Cleanup(s.Close)
	if s.RemoteAddress != server.Addr().String() {
		t.Fatalf("remote address %s does not match %s", s.RemoteAddress, server.Addr())
	}
	check(t, s.Start())
	if s.Start() == nil {
		t.Fatal("started the same session twice")
	}
	phone, inbound := attachPhone(t, s)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	conn, err := phone.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(server.Addr(), port))
	check(t, err)
	defer conn.Close()
	until, _ := ctx.Deadline()
	check(t, conn.SetDeadline(until))
	for i := range 2 {
		if i == 1 {
			s.NetworkChanged()
			s.RequestRenewal()
			for s.LastRenewal() == 0 {
				select {
				case <-ctx.Done():
					t.Fatal("no verified renewal after handoff")
				case <-time.After(10 * time.Millisecond):
				}
			}
			for s.Status() == "Recovering" && ctx.Err() == nil {
				time.Sleep(10 * time.Millisecond)
			}
			if s.Status() == "Recovering" {
				t.Fatal("healthy renewal did not clear recovery state")
			}
		}
		payload := bytes.Repeat([]byte{byte(i), 0x42, 0xfe, 0xff}, 4096)
		_, err := conn.Write(payload)
		check(t, err)
		got := make([]byte, len(payload))
		_, err = io.ReadFull(conn, got)
		check(t, err)
		if !bytes.Equal(got, payload) {
			t.Fatalf("corrupted echo on round trip %d", i)
		}
		p := s.Snapshot().Transport
		if p == nil || p.PublicKey != server.Key.Public().String() || !p.InEngine || !p.InMagicSock ||
			p.RxBytes <= 0 || p.TxBytes <= 0 || p.LastHandshake == 0 || p.LastWrite == 0 {
			t.Fatalf("missing transport statistics after round trip %d: %+v", i, p)
		}
	}

	// Removing the pairing must wake Swift's blocked Receive and stop the
	// active tunnel without a subsequent Start, renewal, or NetworkChanged.
	check(t, os.Remove(path))
	select {
	case <-inbound:
		if s.Status() != "Disconnected" {
			t.Fatal("session still connected after removing the pairing")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("unpair did not stop the packet reader")
	}
}
