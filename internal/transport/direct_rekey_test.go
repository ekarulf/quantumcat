package transport

import (
	"bytes"
	"context"
	"crypto/sha256"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/proxy"
	"github.com/tailscale/tailcat"
	"github.com/tailscale/wireguard-go/tun/netstack"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
)

var rekeyLease = flag.Duration("rekey-lease", 12*time.Second, "test lease, use 200s to outlast the old WireGuard traffic keys")

// Exercise the production client, SOCKS dispatch, shared worker and WireGuard
// with an application TCP connection that must survive every key change.
func TestDirectSOCKSRenewal(t *testing.T) {
	for _, packet := range []bool{false, true} {
		t.Run(fmt.Sprintf("PacketDevice=%v", packet), func(t *testing.T) {
			t.Parallel()
			testDirectRekey(t, packet)
		})
	}
}

func testDirectRekey(t *testing.T, packet bool) {
	lease := *rekeyLease
	ctx, cancel := context.WithTimeout(t.Context(), lease+35*time.Second)
	defer cancel()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	must(err)
	defer target.Close()
	go func() {
		conn, err := target.Accept()
		if err == nil {
			defer conn.Close()
			io.Copy(conn, conn)
		}
	}()
	relay := derpserver.New(key.NewNode(), t.Logf)
	httpRelay := httptest.NewTLSServer(derpserver.Handler(relay))
	defer httpRelay.Close()
	defer relay.Close()
	stun, closeSTUN := stuntest.ServeWithPacketListener(t, nettype.Std{})
	defer closeSTUN()
	si, err := software.Generate()
	must(err)
	defer si.Destroy()
	ci, err := software.Generate()
	must(err)
	defer ci.Destroy()
	sp, err := si.PublicKey(ctx)
	must(err)
	cp, err := ci.PublicKey(ctx)
	must(err)
	s := serverWithLifetime(si, sp, key.NewNode(), func(yield func(protocol.PeerID, []byte) bool) {
		yield(protocol.ID(cp), cp)
	}, lease)
	s.Region = &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "test", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		DERPPort: httpRelay.Listener.Addr().(*net.TCPAddr).Port, STUNPort: stun.Port,
		STUNTestIP: "127.0.0.1", InsecureForTests: true,
	}}}
	var commits, socksFrames, relayFrames atomic.Int32
	var installedHash atomic.Value
	bootstrap := s.Bootstrap
	s.Bootstrap = func(src key.NodePublic, packet []byte) ([]byte, *tailcat.AuthenticatedPeer) {
		reply, peer := bootstrap(src, packet)
		if peer != nil {
			committed := peer.Installed
			hash := sha256.Sum256(peer.PSK[:])
			peer.Installed = func(ok bool) {
				committed(ok)
				if ok {
					installedHash.Store(hash)
					commits.Add(1)
				}
			}
		}
		return reply, peer
	}
	var dropAck, forceRelay atomic.Bool
	var droppedFinish, appSource atomic.Value
	open := func(remote net.Addr) (func([]byte) []byte, func(), bool) {
		if appSource.Load() == remote.String() {
			t.Error("renewal reused the active SOCKS connection's source port")
		}
		if forceRelay.Load() {
			return nil, nil, false
		}
		exchange, release, ok := s.OpenRenewal(remote)
		if !ok {
			return nil, nil, false
		}
		return func(frame []byte) []byte {
			socksFrames.Add(1)
			reply := exchange(frame)
			if len(reply) > 0 && reply[5] == protocol.ServerAccepted && dropAck.CompareAndSwap(true, false) {
				droppedFinish.Store(bytes.Clone(frame))
				if commits.Load() == 3 {
					forceRelay.Store(true)
				}
				return nil // Simulate stream failure after commit, before writing the ACK.
			}
			return reply
		}, release, true
	}
	s.OnTCP = func(port uint16) func(net.Conn) {
		if port != 1 {
			return nil
		}
		return func(conn net.Conn) {
			proxy.ServeWithRenewal(conn, func(dst string) bool {
				appSource.Store(conn.RemoteAddr().String())
				return dst == target.Addr().String()
			}, open)
		}
	}
	must(s.Start())
	defer s.Close()
	c, err := Client(ci, software.NewKEM, sp, s.TailcatAddr())
	must(err)
	defer c.Close()
	openApp := func(ctx context.Context) (net.Conn, error) { return c.DialTCPPort(ctx, 1) }
	if packet {
		dev, phone, err := netstack.CreateNetTUN([]netip.Addr{tailcat.NodeAddress(c.PublicKey())}, nil, 1280)
		must(err)
		c.PacketDevice = packetTestTUN{dev}
		// The test TCP stack stands in for Apple's NWConnection. Both
		// application and renewal sockets must use the same port allocator.
		c.DialRenewal = func(ctx context.Context) (net.Conn, error) {
			return phone.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(s.Addr(), 1))
		}
		openApp = c.DialRenewal
	}

	// Observe the real DERP fallback and the authenticated result without
	// replacing either transport or exposing keys to the test log.
	renewal := c.Renewal
	var confirmed [32]byte
	var recoveredOverDERP bool
	c.Renewal = func(ctx context.Context, send func([]byte) error, recv <-chan []byte) (tailcat.PresharedKey, error) {
		psk, err := renewal(ctx, func(frame []byte) error {
			relayFrames.Add(1)
			if forceRelay.Load() {
				if !bytes.Equal(frame, droppedFinish.Load().([]byte)) {
					t.Error("DERP fallback changed the finish")
				}
				recoveredOverDERP = true
			}
			return send(frame)
		}, recv)
		if err == nil {
			confirmed = sha256.Sum256(psk[:])
		}
		return psk, err
	}
	_, err = c.Ping(ctx)
	must(err)
	must(c.Probe(ctx))
	stream, err := openApp(ctx)
	must(err)
	app, err := proxy.Dial(ctx, stream, target.Addr().String())
	must(err)
	defer app.Close()
	echo := func(n byte) {
		t.Helper()
		must(app.SetDeadline(time.Now().Add(3 * time.Second)))
		_, err := app.Write([]byte{n})
		must(err)
		var got [1]byte
		_, err = io.ReadFull(app, got[:])
		must(err)
		if got[0] != n {
			t.Fatal("application stream corrupted")
		}
	}
	echo(1)
	for until := time.Now().Add(5 * time.Second); !c.IsDirect() && time.Now().Before(until); {
		time.Sleep(20 * time.Millisecond)
	}
	renew := func(want int32) {
		t.Helper()
		if !c.IsDirect() {
			t.Fatal("no direct path before renewal")
		}
		previous := installedHash.Load()
		before := socksFrames.Load()
		step, stop := context.WithTimeout(ctx, 8*time.Second)
		defer stop()
		must(c.Renew(step))
		must(c.Probe(step))
		if n := commits.Load(); n != want || installedHash.Load() == previous || installedHash.Load() != confirmed {
			t.Fatalf("renewal failed to install one fresh matching key: commits %d, want %d", n, want)
		}
		if socksFrames.Load()-before < 2 || dropAck.Load() {
			t.Fatal("did not complete the expected SOCKS exchange")
		}
	}
	renew(2)
	if n := relayFrames.Load(); n != 0 {
		t.Fatalf("healthy tunnel needed %d explicit DERP sends", n)
	}
	dropAck.Store(true)
	renew(3)
	if !recoveredOverDERP || !forceRelay.Load() {
		t.Fatal("missing cross-path finish retry")
	}
	forceRelay.Store(false)
	t.Log("same finish recovered the dropped ACK over DERP, one new install")
	priorExpiry := time.Now().Add(lease)
	httpRelay.Close() // Stop accepting reconnects.
	relay.Close()     // Also close hijacked sessions.
	closeSTUN()
	echo(2)
	// Leave enough separation to test beyond the pre-outage lease.
	time.Sleep(5 * time.Second)
	dropAck.Store(true)
	before := time.Now()
	beforeFrames := socksFrames.Load()
	renew(4)
	if socksFrames.Load()-beforeFrames < 3 {
		t.Fatal("missing in-tunnel finish retry")
	}
	echo(3)
	t.Log("DERP and STUN offline, fresh matching PSKs installed once despite lost ACK")
	for time.Now().Before(priorExpiry.Add(time.Second)) {
		time.Sleep(250 * time.Millisecond)
		echo(4)
	}
	if !c.IsDirect() || commits.Load() != 4 {
		t.Fatal("lost direct tunnel or unexpected extra commit")
	}
	if !c.Status().Peer[s.Key.Public()].LastHandshake.After(before) {
		t.Fatal("no later WireGuard handshake observed")
	}
	t.Logf("same application connection works past previous lease, later WireGuard handshake observed (%.1fs since renewal started)", time.Since(before).Seconds())
}
