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
	"sync"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/proxy"
	"github.com/ekarulf/quantumcat/internal/transport"
	"github.com/tailscale/tailcat"
	"github.com/tailscale/wireguard-go/tun"
	"github.com/tailscale/wireguard-go/tun/netstack"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/packet"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/filter"
)

// Model a single iOS interface with one local address. Route outgoing
// packets by destination only and feed all replies to the same stack.
func attachSharedPhone(t *testing.T, local netip.Addr, sessions []*Session) *netstack.Net {
	t.Helper()
	dev, phone, err := netstack.CreateNetTUN([]netip.Addr{local}, nil, MTU)
	check(t, err)
	routes := make(map[[16]byte]*Session)
	var readers sync.WaitGroup
	for _, s := range sessions {
		routes[s.remote] = s
		readers.Go(func() {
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
		})
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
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
				ip := slab[p.Offset : p.Offset+p.Size]
				if s := routes[[16]byte(ip[24:40])]; s != nil {
					s.Send(ip)
				}
			}
		}
	}()
	t.Cleanup(func() {
		for _, s := range sessions {
			s.Close()
		}
		readers.Wait()
		dev.Close()
		<-done
	})
	return phone
}

func TestSharedPhoneTwoAuthenticatedServers(t *testing.T) {
	relay := derpserver.New(key.NewNode(), t.Logf)
	https := httptest.NewTLSServer(derpserver.Handler(relay))
	t.Cleanup(func() { relay.Close(); https.Close() })
	stun, stopSTUN := stuntest.Serve(t)
	t.Cleanup(stopSTUN)
	ci, cp := testIdentity(t)
	const port = 2222
	sessions := make([]*Session, 2)
	for i := range sessions {
		si, sp := testIdentity(t)
		server := transport.Server(si, sp, key.NewNode(), func(yield func(protocol.PeerID, []byte) bool) {
			yield(protocol.ID(cp), cp)
		})
		server.Region = &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
			Name: "test", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
			DERPPort: https.Listener.Addr().(*net.TCPAddr).Port, STUNPort: stun.Port,
			STUNTestIP: "127.0.0.1", InsecureForTests: true,
		}}}
		// Both servers publish the same ports. Each prepends its own marker
		// to the TCP stream and to each UDP reply to detect misrouting.
		marker := byte(i + 1)
		server.ServedTCPPorts = []filter.PortRange{{First: port, Last: port}}
		server.ServedUDPPorts = []filter.PortRange{{First: port, Last: port}}
		server.OnTCP = func(uint16) func(net.Conn) {
			return func(c net.Conn) {
				defer c.Close()
				c.Write([]byte{marker})
				io.Copy(c, c)
			}
		}
		server.OnUDP = func(uint16) func(tailcat.ConnPacketConn) {
			return func(c tailcat.ConnPacketConn) {
				defer c.Close()
				framed := proxy.FramedUDP(c)
				var b [MTU]byte
				b[0] = marker
				for {
					n, err := framed.Read(b[1:])
					if err != nil {
						return
					}
					if _, err := framed.Write(b[:n+1]); err != nil {
						return
					}
				}
			}
		}
		check(t, server.Start())
		t.Cleanup(func() { server.Close() })
		path := filepath.Join(t.TempDir(), "server.qpeer")
		id := protocol.ID(sp).String()
		check(t, config.WriteNew(path, config.Peer{Version: config.PeerVersion, Name: "server",
			PeerID: id, PublicKey: sp, Endpoint: server.TailcatAddr()}))
		s, err := New(ci, software.NewKEM, path, id, protocol.ID(cp).String())
		check(t, err)
		t.Cleanup(s.Close)
		sessions[i] = s
	}
	first, second := sessions[0], sessions[1]
	if first.LocalAddress == second.LocalAddress || first.client.PublicKey() == second.client.PublicKey() {
		t.Fatal("sessions reused a WireGuard identity or wire address")
	}
	started := make(chan error, len(sessions))
	for _, s := range sessions {
		check(t, s.SetSystemAddress(first.LocalAddress))
		go func() { started <- s.Start() }()
	}
	for range sessions {
		check(t, <-started)
	}
	local := netip.MustParseAddr(first.LocalAddress)
	t.Run("app ping6", func(t *testing.T) {
		for _, s := range sessions {
			t.Run(s.RemoteAddress, func(t *testing.T) {
				t.Parallel()
				rtt, err := s.Ping6()
				check(t, err)
				// A loopback round trip can complete within one clock tick.
				if rtt < 0 || rtt >= time.Second || len(s.toOS) != 0 {
					t.Fatalf("app ping6 RTT %v, system packets %d", rtt, len(s.toOS))
				}
			})
		}
	})
	t.Run("ping6", func(t *testing.T) {
		// Exercise both the original and translated source address before
		// attaching the shared stack, which would consume the echo replies.
		for _, s := range sessions {
			for seq, size := range []int{0, 5, 56, MTU - 48} {
				body := append([]byte{0x12, 0x34, 0, byte(seq)}, bytes.Repeat([]byte{0xab}, size)...)
				if !s.Send(echoPacket(local.As16(), s.remote, packet.ICMP6EchoRequest, body)) {
					t.Fatalf("dropped %d-byte ping to %s", size, s.RemoteAddress)
				}
				select {
				case got := <-s.toOS:
					want := echoPacket(s.remote, local.As16(), packet.ICMP6EchoReply, body)
					// Ignore the server's choice of flow label and hop limit.
					if len(got) != len(want) || got[6] != want[6] || !bytes.Equal(got[8:], want[8:]) {
						t.Fatalf("incorrect %d-byte echo reply from %s", size, s.RemoteAddress)
					}
				case <-time.After(5 * time.Second):
					t.Fatalf("no reply to %d-byte ping to %s", size, s.RemoteAddress)
				}
			}
		}
	})
	phone := attachSharedPhone(t, local, sessions)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	// One application UDP source port simultaneously targets both servers.
	udp, err := phone.ListenUDPAddrPort(netip.AddrPortFrom(local, 51000))
	check(t, err)
	defer udp.Close()
	check(t, udp.SetDeadline(deadline))
	var streams [2]net.Conn
	var targets [2]netip.AddrPort
	for i, s := range sessions {
		targets[i] = netip.AddrPortFrom(netip.MustParseAddr(s.RemoteAddress), port)
		c, err := phone.DialContextTCPAddrPort(ctx, targets[i])
		check(t, err)
		defer c.Close()
		check(t, c.SetDeadline(deadline))
		streams[i] = c
		var marker [1]byte
		_, err = io.ReadFull(c, marker[:])
		check(t, err)
		if marker[0] != byte(i+1) {
			t.Fatal("TCP reached the wrong server")
		}
	}
	exchange := func(peers ...int) {
		t.Helper()
		var buf [MTU]byte
		data := bytes.Repeat([]byte{0x55}, 1201) // odd segment, two QUD1 frames
		for _, i := range peers {
			_, err := streams[i].Write(data)
			check(t, err)
			_, err = udp.WriteTo(data, net.UDPAddrFromAddrPort(targets[i]))
			check(t, err)
		}
		expected := make(map[netip.AddrPort]byte)
		for _, i := range peers {
			_, err := io.ReadFull(streams[i], buf[:len(data)])
			check(t, err)
			if !bytes.Equal(buf[:len(data)], data) {
				t.Fatalf("bad TCP echo from server %d", i)
			}
			expected[targets[i]] = byte(i + 1)
		}
		for range peers {
			n, from, err := udp.ReadFrom(buf[:])
			check(t, err)
			addr := from.(*net.UDPAddr).AddrPort()
			if marker, ok := expected[addr]; !ok || n != len(data)+1 || buf[0] != marker || !bytes.Equal(buf[1:n], data) {
				t.Fatalf("incorrect or misrouted UDP reply from %v", addr)
			}
			delete(expected, addr)
		}
	}
	exchange(0, 1)
	// Even the session that contributed the shared address can be removed
	// without invalidating the surviving session or its existing sockets.
	check(t, os.Remove(first.pinPath))
	select {
	case <-first.done:
	case <-time.After(4 * time.Second):
		t.Fatal("removed session stayed active")
	}
	first.Close()
	exchange(1)
}
