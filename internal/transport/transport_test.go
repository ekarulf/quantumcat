package transport

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/derp/derpserver"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
)

func TestMain(m *testing.M) {
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
	os.Exit(m.Run())
}

func TestServerLeaseExpiry(t *testing.T) {
	start := time.Now()
	lease := newServerLease(start, SessionLifetime)
	if lease.start != start || lease.wallStart != start.Round(0) {
		t.Fatal("expected both monotonic and wall readings from the same instant")
	}
	for _, tc := range []struct {
		name          string
		elapsed, wall time.Duration
		want          bool
	}{
		{"issued", 0, 0, true},
		{"before deadline", time.Hour - 1, time.Hour - 1, true},
		{"at deadline", time.Hour, time.Hour, false},
		{"brief sleep", time.Minute, 59 * time.Minute, true},
		{"slept through deadline", time.Minute, time.Hour, false},
		{"rollback at elapsed deadline", time.Hour, 50 * time.Minute, false},
		{"rollback before issuance", time.Minute, -time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Go advances both clocks together in Add. Offset only the wall
			// origin to simulate a suspend or clock correction without waiting.
			l := lease
			l.wallStart = l.wallStart.Add(tc.elapsed - tc.wall)
			if got := l.valid(start.Add(tc.elapsed)); got != tc.want {
				t.Fatalf("elapsed %v, wall %v: valid = %v, want %v", tc.elapsed, tc.wall, got, tc.want)
			}
		})
	}
}

func TestRejectedAdmissionNeverAcknowledged(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	relay := derpserver.New(key.NewNode(), t.Logf)
	httpRelay := httptest.NewTLSServer(derpserver.Handler(relay))
	t.Cleanup(func() { relay.Close(); httpRelay.Close() })
	stun, closeSTUN := stuntest.ServeWithPacketListener(t, nettype.Std{})
	defer closeSTUN()
	si, _ := software.Generate()
	ci, _ := software.Generate()
	sp, _ := si.PublicKey(ctx)
	cp, _ := ci.PublicKey(ctx)
	server := Server(si, sp, key.NewNode(), func(yield func(protocol.PeerID, []byte) bool) { yield(protocol.ID(cp), cp) })
	server.Region = &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "test", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		DERPPort: httpRelay.Listener.Addr().(*net.TCPAddr).Port, STUNPort: stun.Port, STUNTestIP: "127.0.0.1", InsecureForTests: true,
	}}}
	var admissions, finishes atomic.Int32
	server.AllowClient = func(key.NodePublic) bool {
		admissions.Add(1)
		return false
	}
	original := server.Bootstrap
	server.Bootstrap = func(src key.NodePublic, packet []byte) ([]byte, *tailcat.AuthenticatedPeer) {
		kind, _, _ := protocol.Parse(packet)
		if kind == protocol.ClientFinish {
			finishes.Add(1)
		}
		return original(src, packet)
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := Client(ci, software.NewKEM, sp, server.TailcatAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err = client.Ping(ctx); err == nil {
		t.Fatal("acknowledged rejected admission")
	}
	if admissions.Load() != 1 || finishes.Load() < 2 {
		t.Fatalf("failure/retry path not exercised: admissions=%d finishes=%d", admissions.Load(), finishes.Load())
	}
	if len(server.Status().Peer) != 0 {
		t.Fatal("rejected admission retained peer state")
	}
}
func TestTunnelAuthenticationLossAndRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	relay := derpserver.New(key.NewNode(), t.Logf)
	httpRelay := httptest.NewTLSServer(derpserver.Handler(relay))
	t.Cleanup(func() { relay.Close(); httpRelay.Close() })
	stun, closeSTUN := stuntest.ServeWithPacketListener(t, nettype.Std{})
	defer closeSTUN()
	region := &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "test1", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		DERPPort: httpRelay.Listener.Addr().(*net.TCPAddr).Port, STUNPort: stun.Port, STUNTestIP: "127.0.0.1", InsecureForTests: true,
	}}}
	si, _ := software.Generate()
	ci, _ := software.Generate()
	sp, _ := si.PublicKey(ctx)
	cp, _ := ci.PublicKey(ctx)
	var revoked atomic.Bool
	server := Server(si, sp, key.NewNode(), func(yield func(protocol.PeerID, []byte) bool) {
		if !revoked.Load() {
			yield(protocol.ID(cp), cp)
		}
	})
	server.Region = region
	server.Logf = t.Logf
	server.OnTCP = func(p uint16) func(net.Conn) {
		if p != 2222 {
			return nil
		}
		return func(c net.Conn) { defer c.Close(); io.Copy(c, c) }
	}
	original := server.Bootstrap
	var droppedHello, droppedAck atomic.Bool
	server.Bootstrap = func(src key.NodePublic, p []byte) ([]byte, *tailcat.AuthenticatedPeer) {
		reply, session := original(src, p)
		kind, _, _ := protocol.Parse(reply)
		if kind == protocol.ServerHello && droppedHello.CompareAndSwap(false, true) {
			reply = nil
		}
		if kind == protocol.ServerAccepted && droppedAck.CompareAndSwap(false, true) {
			reply = nil
		}
		return reply, session
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	ciAddr, err := tailcat.ParseAddr(server.TailcatAddr())
	if err != nil || !ciAddr.PresharedKey.IsZero() {
		t.Fatal("descriptor exposes PSK")
	}
	client, err := Client(ci, software.NewKEM, sp, server.TailcatAddr())
	legacy := tailcat.NewClient(server.TailcatAddr())
	legacy.Logf = t.Logf
	legacyCtx, stopLegacy := context.WithTimeout(ctx, 750*time.Millisecond)
	_, legacyErr := legacy.Ping(legacyCtx)
	stopLegacy()
	legacy.Close()
	if legacyErr == nil || len(server.Status().Peer) != 0 {
		t.Fatal("legacy Meow bypassed PQ authentication")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	client.Logf = t.Logf
	conn, err := client.DialTCPPort(ctx, 2222)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	payload := bytes.Repeat([]byte("quantumcat"), 4096)
	go func() { conn.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err = io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatal("tunnel corrupted stream")
	}
	if !droppedHello.Load() || !droppedAck.Load() {
		t.Fatal("loss scenarios not exercised")
	}
	// A second invocation must get an independent PSK without disrupting the first.
	second, err := Client(ci, software.NewKEM, sp, server.TailcatAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	second.Logf = t.Logf
	secondConn, err := second.DialTCPPort(ctx, 2222)
	if err != nil {
		t.Fatal(err)
	}
	defer secondConn.Close()
	secondConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = secondConn.Write([]byte("two")); err != nil {
		t.Fatal(err)
	}
	two := make([]byte, 3)
	if _, err = io.ReadFull(secondConn, two); err != nil || string(two) != "two" {
		t.Fatalf("second session: %q %v", two, err)
	}
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err = conn.Write([]byte("one")); err != nil {
		t.Fatal(err)
	}
	one := make([]byte, 3)
	if _, err = io.ReadFull(conn, one); err != nil || string(one) != "one" {
		t.Fatalf("first session disrupted: %q %v", one, err)
	}
	revoked.Store(true)
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		st := server.Status()
		if len(st.Peer) == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("revoked WireGuard peer remained installed")
}

// TestDisconnectAuthenticatedClient covers the upstream disconnect API with
// Quantumcat's bootstrap and per-peer PSK.
func TestDisconnectAuthenticatedClient(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	relay := derpserver.New(key.NewNode(), t.Logf)
	httpRelay := httptest.NewTLSServer(derpserver.Handler(relay))
	t.Cleanup(func() { relay.Close(); httpRelay.Close() })
	stun, closeSTUN := stuntest.ServeWithPacketListener(t, nettype.Std{})
	defer closeSTUN()
	si, _ := software.Generate()
	ci, _ := software.Generate()
	sp, _ := si.PublicKey(ctx)
	cp, _ := ci.PublicKey(ctx)
	server := Server(si, sp, key.NewNode(), func(yield func(protocol.PeerID, []byte) bool) { yield(protocol.ID(cp), cp) })
	server.Region = &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "test", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		DERPPort: httpRelay.Listener.Addr().(*net.TCPAddr).Port, STUNPort: stun.Port, STUNTestIP: "127.0.0.1", InsecureForTests: true,
	}}}
	var allow atomic.Bool
	allow.Store(true)
	server.AllowClient = func(key.NodePublic) bool { return allow.Load() }
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client, err := Client(ci, software.NewKEM, sp, server.TailcatAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	allow.Store(false)
	if !server.DisconnectClient(client.PublicKey()) {
		t.Fatal("authenticated client was not disconnected")
	}
	if server.DisconnectClient(client.PublicKey()) {
		t.Fatal("disconnected client remained installed")
	}
	if len(server.Status().Peer) != 0 {
		t.Fatal("disconnected client remained in the network map")
	}
	probeCtx, stopProbe := context.WithTimeout(ctx, 300*time.Millisecond)
	if err := client.Probe(probeCtx); err == nil {
		t.Fatal("disconnected client still had an encrypted data path")
	}
	stopProbe()
	renewalCtx, stopRenewal := context.WithTimeout(ctx, time.Second)
	defer stopRenewal()
	if err := client.Renew(renewalCtx); err == nil {
		t.Fatal("disconnected client renewed despite rejected admission")
	}
	if len(server.Status().Peer) != 0 {
		t.Fatal("rejected renewal reinstalled disconnected peer")
	}
}
