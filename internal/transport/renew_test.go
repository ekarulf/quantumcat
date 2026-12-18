package transport

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
	"tailscale.com/wgengine/filter"
)

func TestWatchRecoversAfterSleepAndFailedProbe(t *testing.T) {
	for _, sleep := range []bool{true, false} {
		t.Run(fmt.Sprint("sleep=", sleep), func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			ticks := make(chan time.Time, 20)
			for i := 0; i < cap(ticks); i++ {
				ticks <- time.Time{} // Deliberately stale: watch must read now().
			}
			clock := time.Unix(100, 0)
			reads, probes, refreshes, attempts := 0, 0, 0, 0
			watch(ctx, func(context.Context) error {
				attempts++
				if attempts == 1 {
					return errors.New("network still offline")
				}
				cancel()
				return nil
			}, func(context.Context) error {
				probes++
				return errors.New("blackholed data path")
			}, func() error { refreshes++; return nil }, time.Hour, time.Second, ticks, func() time.Time {
				reads++
				if sleep && reads == 2 {
					clock = clock.Add(2 * time.Hour)
				} else {
					clock = clock.Add(5 * time.Second)
				}
				return clock
			}, Maintenance{})
			if attempts != 2 || refreshes != 2 || (!sleep && probes == 0) {
				t.Fatalf("attempts=%d refreshes=%d probes=%d", attempts, refreshes, probes)
			}
		})
	}
}

func TestClosedMaintenanceInputsKeepScheduledRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		path, renew := make(chan struct{}), make(chan struct{})
		close(path)
		close(renew)
		start := time.Now()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		watch(ctx, func(context.Context) error {
			cancel()
			return nil
		}, nil, func() error {
			t.Fatal("closed path input triggered a network refresh")
			return nil
		}, 5*time.Second, time.Second, ticker.C, time.Now, Maintenance{PathChanged: path, RenewNow: renew})
		if elapsed := time.Since(start); elapsed != 5*time.Second {
			t.Fatalf("scheduled renewal after %v, want 5s", elapsed)
		}
	})
}

func TestRenewalRetriesWithoutExiting(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	attempts, failures := 0, 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		maintain(ctx, func(context.Context) error {
			attempts++
			if attempts == 1 {
				return errors.New("temporary loss")
			}
			if attempts == 3 {
				cancel()
			}
			return nil
		}, 10*time.Millisecond, time.Millisecond, func(error) { failures++ })
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("renewal did not retry/shut down")
	}
	if attempts != 3 || failures != 1 {
		t.Fatalf("attempts=%d failures=%d", attempts, failures)
	}
}

func TestTCPStreamSurvivesRenewalAndLostAcknowledgement(t *testing.T) {
	// Allow real DERP/WireGuard retries on hosted race-test runners. The lease
	// must exceed bootstrap + rebind + the first renewal, or this tests accidental
	// expiry during setup rather than preservation of a renewed TCP stream.
	const lease = 30 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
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
	var revoked, wrongOwner atomic.Bool
	server := serverWithLifetime(si, sp, key.NewNode(), func(yield func(protocol.PeerID, []byte) bool) {
		if !revoked.Load() {
			yield(protocol.ID(cp), cp)
		}
	}, lease)
	server.Region = &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "test", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		DERPPort: httpRelay.Listener.Addr().(*net.TCPAddr).Port, STUNPort: stun.Port, STUNTestIP: "127.0.0.1", InsecureForTests: true,
	}}}
	server.OnTCP = func(port uint16) func(net.Conn) {
		if port != 2222 {
			return nil
		}
		return func(c net.Conn) { defer c.Close(); io.Copy(c, c) }
	}
	server.ServedUDPPorts = []filter.PortRange{{First: 60001, Last: 60001}}
	server.OnUDP = func(port uint16) func(tailcat.ConnPacketConn) {
		if port != 60001 {
			return nil
		}
		return func(c tailcat.ConnPacketConn) {
			defer c.Close()
			var b [128]byte
			for {
				c.SetReadDeadline(time.Now().Add(2 * time.Second))
				n, err := c.Read(b[:])
				if err != nil {
					return
				}
				if _, err = c.Write(b[:n]); err != nil {
					return
				}
			}
		}
	}
	var commits atomic.Int32
	var droppedAck, freshPSK atomic.Bool
	var previous tailcat.PresharedKey // Accessed only by serialized bootstrap worker.
	original := server.Bootstrap
	server.Bootstrap = func(src key.NodePublic, packet []byte) ([]byte, *tailcat.AuthenticatedPeer) {
		reply, peer := original(src, packet)
		if peer != nil {
			if wrongOwner.Load() {
				peer.Identity[0] ^= 1
			}
			if !previous.IsZero() && previous != peer.PSK {
				freshPSK.Store(true)
			}
			previous = peer.PSK
			installed := peer.Installed
			peer.Installed = func(ok bool) {
				installed(ok)
				if ok {
					commits.Add(1)
				}
			}
			// Lose the first renewal's ACK after the server has installed its PSK.
			if commits.Load() > 0 && droppedAck.CompareAndSwap(false, true) {
				reply = nil
			}
		}
		return reply, peer
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	c, err := Client(ci, software.NewKEM, sp, server.TailcatAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	conn, err := c.DialTCPPort(ctx, 2222)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	node, addr := c.PublicKey(), conn.LocalAddr().String()
	exchange := func(value uint32) {
		t.Helper()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		var sent, received [4]byte
		binary.BigEndian.PutUint32(sent[:], value)
		if _, err := conn.Write(sent[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(conn, received[:]); err != nil {
			t.Fatalf("TCP exchange %d: %v (commits=%d, ackLoss=%v, serverPeers=%d)", value, err, commits.Load(), droppedAck.Load(), len(server.Status().Peer))
		}
		if received != sent {
			t.Fatal("TCP stream corrupted during renewal")
		}
	}
	exchange(0)
	udp, err := c.DialUDPPort(ctx, 60001)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	udpExchange := func() {
		t.Helper()
		udp.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := udp.Write([]byte("wake")); err != nil {
			t.Fatal(err)
		}
		var b [128]byte
		n, err := udp.Read(b[:])
		if err != nil || string(b[:n]) != "wake" {
			t.Fatalf("UDP echo: %q %v", b[:n], err)
		}
	}
	udpExchange()
	if err := c.RefreshNetwork(); err != nil {
		t.Fatal(err)
	}
	probeCtx, stopProbe := context.WithTimeout(ctx, 10*time.Second)
	if err := c.Probe(probeCtx); err != nil {
		t.Fatal(err)
	}
	stopProbe()
	exchange(1) // Outer socket rebind must not replace the TCP stack.
	initialHandshake := time.Time{}
	for _, peer := range c.Status().Peer {
		initialHandshake = peer.LastHandshake
	}
	if initialHandshake.IsZero() {
		t.Fatal("initial WireGuard handshake not recorded")
	}
	renewCtx, stopRenewal := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); maintain(renewCtx, c.Renew, 3*time.Second, 200*time.Millisecond, nil) }()
	defer func() { stopRenewal(); <-done }()
	until := time.Now().Add(lease + 4*time.Second) // Beyond the original server lease.
	for sequence := uint32(1); time.Now().Before(until); sequence++ {
		exchange(sequence)
		time.Sleep(50 * time.Millisecond)
	}
	stopRenewal()
	<-done
	if commits.Load() < 3 || !droppedAck.Load() || !freshPSK.Load() {
		t.Fatalf("renewal scenarios missing: commits=%d ackLoss=%v freshPSK=%v", commits.Load(), droppedAck.Load(), freshPSK.Load())
	}
	if c.PublicKey() != node || conn.LocalAddr().String() != addr {
		t.Fatal("renewal changed the transport identity or local address")
	}
	newHandshake := false
	for _, peer := range c.Status().Peer {
		newHandshake = peer.LastHandshake.After(initialHandshake)
	}
	if !newHandshake {
		t.Fatal("no later WireGuard handshake observed")
	}

	// An existing node cannot be taken over by a different authenticated identity.
	wrongOwner.Store(true)
	rejectCtx, stopReject := context.WithTimeout(ctx, 3*time.Second)
	if err := c.Renew(rejectCtx); err == nil {
		t.Fatal("accepted renewal for different identity")
	}
	stopReject()
	wrongOwner.Store(false)
	exchange(9999) // Failed renewal must preserve the old live stream.
	// Simulate sleeping beyond the server lease and UDP flow idle timeout.
	// Recovery must work with the existing client and connected UDP socket.
	expiryDeadline := time.Now().Add(lease + 2*time.Second)
	for len(server.Status().Peer) != 0 && time.Now().Before(expiryDeadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if len(server.Status().Peer) != 0 {
		t.Fatal("lease did not expire")
	}
	if err := c.RefreshNetwork(); err != nil {
		t.Fatal(err)
	}
	if err := c.Renew(ctx); err != nil {
		t.Fatal(err)
	}
	probeCtx, stopProbe = context.WithTimeout(ctx, 10*time.Second)
	if err := c.Probe(probeCtx); err != nil {
		t.Fatal(err)
	}
	stopProbe()
	udpExchange()
	revoked.Store(true)
	revokeCtx, stopRevoke := context.WithTimeout(ctx, time.Second)
	if err := c.Renew(revokeCtx); err == nil {
		t.Fatal("revoked identity renewed")
	}
	stopRevoke()
	deadline := time.Now().Add(3 * time.Second)
	for len(server.Status().Peer) != 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if len(server.Status().Peer) != 0 {
		t.Fatal("renewal bypassed revocation")
	}
}

func TestRenewalCancellationInterruptsInFlightAttempt(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		maintain(ctx, func(ctx context.Context) error {
			close(started)
			<-ctx.Done()
			return ctx.Err()
		}, time.Millisecond, time.Millisecond, nil)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("renewal not started")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("renewal blocked shutdown")
	}
}

func TestFailedRenewalKeepsWorkingPath(t *testing.T) {
	for _, sleep := range []bool{false, true} {
		t.Run(fmt.Sprintf("sleep=%t", sleep), func(t *testing.T) {
			testPreserveRenewalPath(t, sleep)
		})
	}
}

func testPreserveRenewalPath(t *testing.T, sleep bool) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		ticks := make(chan time.Time)
		gap, wantRebinds := 10*time.Second, 0
		if sleep {
			gap, wantRebinds = 20*time.Second, 1
		}
		go func() {
			time.Sleep(gap)
			ticks <- time.Now()
			time.Sleep(5 * time.Second)
			ticks <- time.Now()
		}()
		start := time.Now()
		var attempts, failures, probes, rebinds int
		watch(ctx, func(context.Context) error {
			attempts++
			if attempts == 1 {
				return errors.New("no acknowledgement")
			}
			return nil
		}, func(context.Context) error {
			probes++
			return nil
		}, func() error {
			rebinds++
			return nil
		}, 10*time.Second, 5*time.Second, ticks, time.Now, Maintenance{
			Failed: func(error) { failures++ },
			Renewed: func(at time.Time) {
				if at.Sub(start) != gap+5*time.Second || attempts != 2 || failures != 1 || probes != 2 || rebinds != wantRebinds {
					t.Fatalf("renewed at %v attempts=%d failures=%d probes=%d rebinds=%d", at.Sub(start), attempts, failures, probes, rebinds)
				}
				cancel()
			},
		})
	})
}

// A legacy server has no renewal listener. A healthy direct path alone
// must never extend the lease when authenticated renewal is unavailable.
func TestDirectTunnelExpiresDuringRelayOutage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	relay := derpserver.New(key.NewNode(), t.Logf)
	httpRelay := httptest.NewTLSServer(derpserver.Handler(relay))
	defer httpRelay.Close()
	defer relay.Close()
	stun, closeSTUN := stuntest.ServeWithPacketListener(t, nettype.Std{})
	defer closeSTUN()
	si, _ := software.Generate()
	defer si.Destroy()
	ci, _ := software.Generate()
	defer ci.Destroy()
	sp, _ := si.PublicKey(ctx)
	cp, _ := ci.PublicKey(ctx)
	server := serverWithLifetime(si, sp, key.NewNode(), func(yield func(protocol.PeerID, []byte) bool) { yield(protocol.ID(cp), cp) }, 15*time.Second)
	server.Region = &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{Name: "test", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none", DERPPort: httpRelay.Listener.Addr().(*net.TCPAddr).Port, STUNPort: stun.Port, STUNTestIP: "127.0.0.1", InsecureForTests: true}}}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	c, err := Client(ci, software.NewKEM, sp, server.TailcatAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if err := c.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	direct := false
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		for _, p := range c.Status().Peer {
			direct = p.CurAddr != ""
		}
		if direct {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !direct {
		t.Fatal("test did not establish direct path")
	}
	// Stop accepting reconnects as well as closing existing hijacked DERP
	// connections. CloseClientConnections alone excludes hijacked connections
	// and leaves the listener open, so a fast reconnect can still renew.
	httpRelay.Close()
	relay.Close()
	probeCtx, stop := context.WithTimeout(ctx, 2*time.Second)
	if err := c.Probe(probeCtx); err != nil {
		t.Fatal("direct path failed immediately after relay outage:", err)
	}
	stop()
	renewalCtx, stopRenewal := context.WithTimeout(ctx, time.Second)
	if err := c.Renew(renewalCtx); err == nil {
		t.Fatal("renewal unexpectedly succeeded without relay")
	}
	stopRenewal()
	deadline := time.Now().Add(18 * time.Second)
	for len(server.Status().Peer) > 0 && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if len(server.Status().Peer) != 0 {
		t.Fatal("direct traffic extended unauthenticated lease")
	}
	probeCtx, stop = context.WithTimeout(ctx, time.Second)
	defer stop()
	if err := c.Probe(probeCtx); err == nil {
		t.Fatal("expired tunnel still carries traffic")
	}
}

// Test an interface roaming while a stream is open. A healthy path must not
// defer the original lease deadline or trigger a second handshake by itself.
func TestHandoffPreservesLeaseDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	base := time.Unix(100, 0)
	clock := base
	changed := make(chan struct{}, 1)
	changed <- struct{}{}
	ticks := make(chan time.Time, 1)
	var events []string
	watch(ctx, func(context.Context) error {
		if !clock.Equal(base.Add(10 * time.Second)) {
			t.Fatal("renewal moved off schedule")
		}
		events = append(events, "renew")
		return nil
	}, func(context.Context) error {
		events = append(events, "probe")
		return nil
	}, func() error { events = append(events, "refresh"); return nil },
		10*time.Second, time.Second, ticks, func() time.Time {
			now := clock
			if clock == base {
				clock = clock.Add(time.Second)
			}
			return now
		}, Maintenance{PathChanged: changed, Recovering: func(recovering bool) {
			if !recovering {
				clock = base.Add(10 * time.Second)
				ticks <- clock
			}
		}, Renewed: func(at time.Time) { events = append(events, "verified"); cancel() }})
	if fmt.Sprint(events) != "[refresh probe renew probe verified]" {
		t.Fatalf("events %v", events)
	}
}

func TestHandoffDoesNotReportUnverifiedRecovery(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	changed := make(chan struct{}, 1)
	changed <- struct{}{}
	ticks := make(chan time.Time, 1)
	clock := time.Unix(100, 0)
	probes, attempts, failures := 0, 0, 0
	var statuses []bool
	var verified bool
	watch(ctx, func(context.Context) error { attempts++; return nil }, func(context.Context) error {
		probes++
		if probes < 3 {
			return errors.New("relay reachable but no data path")
		}
		return nil
	}, func() error { return nil }, time.Hour, time.Second, ticks, func() time.Time { return clock }, Maintenance{
		PathChanged: changed,
		Recovering: func(r bool) {
			statuses = append(statuses, r)
			if !r && probes < 3 {
				t.Fatal("reported healthy before the encrypted probe succeeded")
			}
		},
		Failed:  func(error) { failures++; clock = clock.Add(2 * time.Second); ticks <- clock },
		Renewed: func(time.Time) { verified = true; cancel() },
	})
	if !verified || probes != 3 || attempts != 2 || failures != 1 || fmt.Sprint(statuses) != "[true false]" {
		t.Fatalf("verified=%t probes=%d attempts=%d failures=%d states=%v", verified, probes, attempts, failures, statuses)
	}
}

type desktopTestClient struct {
	start    time.Time
	attempts []time.Duration
}

func (*desktopTestClient) Renew(context.Context) error { return errors.New("unexpected renewal") }
func (*desktopTestClient) RefreshNetwork() error       { return errors.New("unexpected rebind") }
func (*desktopTestClient) Probe(context.Context) error { return nil }

func (c *desktopTestClient) IsDirect() bool {
	// Direct for two health checks during a pending 128-second retry.
	elapsed := time.Since(c.start)
	return elapsed >= 384*time.Second && elapsed < 444*time.Second
}

func (c *desktopTestClient) RecheckDirect() bool {
	if c.IsDirect() {
		return false
	}
	c.attempts = append(c.attempts, time.Since(c.start))
	return true
}

// Exercise the CLI entry point. Desktop clients don't supply the mobile
// path notifications, so a successful probe must detect silent fallback.
func TestMaintainDesktopDirectDiscovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		client := &desktopTestClient{start: time.Now()}
		go Maintain(ctx, client, func(err error) { t.Error(err) })
		time.Sleep(454 * time.Second)
		cancel()
		synctest.Wait()

		// The relay retries reach the cap at 127s. A healthy direct path
		// clears the next timer, so fallback restarts at 450s, not 511s.
		var want []time.Duration
		for _, seconds := range []int{0, 1, 3, 7, 15, 31, 63, 127, 255, 383, 450, 451, 453} {
			want = append(want, time.Duration(seconds)*time.Second)
		}
		if !slices.Equal(client.attempts, want) {
			t.Fatalf("desktop discovery attempts %v, want %v", client.attempts, want)
		}
	})
}

func TestDirectRediscoveryAfterHealthyRelayProbe(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		path := make(chan struct{}, 1)
		renew := make(chan struct{}, 1)
		var direct atomic.Bool
		var attempts []time.Duration
		var rebinds, directProbes, renewals int
		var needsProbe bool
		start := time.Now()
		go func() {
			ticks := time.NewTicker(5 * time.Second)
			defer ticks.Stop()
			watch(ctx, func(context.Context) error { renewals++; return nil },
				func(context.Context) error {
					needsProbe = false
					if direct.Load() {
						directProbes++
					}
					return nil
				},
				func() error { rebinds++; needsProbe = true; return nil },
				time.Hour, time.Second, ticks.C, time.Now, Maintenance{
					PathChanged: path,
					RenewNow:    renew,
					IsDirect:    direct.Load,
					RecheckDirect: func() bool {
						if needsProbe {
							t.Error("discovery before post-handoff probe")
						}
						if direct.Load() {
							return false
						}
						attempts = append(attempts, time.Since(start))
						return true
					},
				})
		}()

		// Check every attempt, including any early retries caused by the
		// 5s maintenance ticks, 30s health probes or a lease renewal.
		checkThrough := func(seconds int, want ...int) {
			t.Helper()
			time.Sleep(time.Duration(seconds)*time.Second - time.Since(start))
			synctest.Wait()
			if len(attempts) != len(want) {
				t.Fatalf("through %ds: attempts %v, want seconds %v", seconds, attempts, want)
			}
			for i, sec := range want {
				if attempts[i] != time.Duration(sec)*time.Second {
					t.Fatalf("through %ds: attempts %v, want seconds %v", seconds, attempts, want)
				}
			}
			attempts = nil
		}

		// A continuous relay doubles up to 128s, then holds that delay.
		checkThrough(210, 0, 1, 3, 7, 15, 31, 63, 127)
		renew <- struct{}{}
		checkThrough(512, 255, 383, 511)

		// No OS event. Two healthy direct probes must cancel the pending
		// retry at 639s. The next probe catches the silent return to DERP.
		direct.Store(true)
		checkThrough(572)
		if directProbes != 2 {
			t.Fatalf("got %d healthy direct probes, want 2", directProbes)
		}
		direct.Store(false)
		checkThrough(730, 600, 601, 603, 607, 615, 631, 663, 727)

		// Roaming while backed off starts a fresh series immediately.
		path <- struct{}{}
		checkThrough(733, 730, 731, 733)
		direct.Store(true)
		checkThrough(900)
		stop()
		synctest.Wait()
		if rebinds != 1 || renewals != 1 {
			t.Fatalf("rebinds=%d renewals=%d", rebinds, renewals)
		}
	})
}
