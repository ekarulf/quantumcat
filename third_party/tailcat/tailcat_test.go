// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailcat

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netmon"
	"tailscale.com/tstest"
	"tailscale.com/tstest/integration"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/util/eventbus"
	"tailscale.com/wgengine/filter"
)

// TestStatusReportsPeers checks that each end reports its connected peer.
func TestStatusReportsPeers(t *testing.T) {
	t.Parallel()

	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	var allow KeySet
	s := &Server{Key: key.NewNode(), Logf: mkLogger(t, "server"), Region: reg, AllowClient: allow.Contains}
	t.Cleanup(func() { s.Close() })
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	c := &Client{Server: s.TailcatAddr(), Logf: mkLogger(t, "client")}
	t.Cleanup(func() { c.Close() })
	if got := c.Status(); got != nil {
		t.Fatalf("Status before start = %v, want nil", got)
	}
	allow.Add(c.PublicKey())

	// A successful ping means the server has fully added us as a peer.
	PingForTest(t, s, c)

	checkPeer := func(status func() *ipnstate.Status, peer key.NodePublic) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			st := status()
			if st == nil || st.Peer[peer] == nil {
				t.Fatalf("Status missing peer %v: %v", peer, st)
			}
			ps := st.Peer[peer]
			if ps.CurAddr != "" || ps.Relay != "" {
				return
			}
			// The path may still be settling.
			if time.Now().After(deadline) {
				t.Fatalf("peer status has neither CurAddr nor Relay: %v", logger.AsJSON(ps))
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	checkPeer(s.Status, c.PublicKey())
	checkPeer(c.Status, s.Key.Public())

	// A status poll may overlap shutdown.
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	c.Status()
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if got := c.Status(); got != nil {
		t.Fatalf("Status after close = %v, want nil", got)
	}
}

// TestNetmonFallback checks that a Server and Client still work when the
// OS network state can't be monitored, as in sandboxes without netlink.
//
// It isn't parallel because it replaces netmonNew for the whole package.
func TestNetmonFallback(t *testing.T) {
	var failed atomic.Int32
	tstest.Replace(t, &netmonNew, func(*eventbus.Bus, logger.Logf) (*netmon.Monitor, error) {
		failed.Add(1)
		return nil, errors.New("netlink unavailable")
	})

	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	s := &Server{Key: key.NewNode(), Logf: mkLogger(t, "server"), Region: dm.Regions[1]}
	t.Cleanup(func() { s.Close() })
	s.OnTCP = func(port uint16) (handler func(net.Conn)) {
		return func(c net.Conn) {
			io.WriteString(c, "Hello without netmon\n")
			c.Close()
		}
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	c := &Client{Server: s.TailcatAddr(), Logf: mkLogger(t, "client")}
	t.Cleanup(func() { c.Close() })
	PingForTest(t, s, c)
	if got := failed.Load(); got != 2 {
		t.Errorf("netmonNew called %d times; want 2 (server and client)", got)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := c.DialTCPPort(ctx, 80)
	if err != nil {
		t.Fatalf("DialTCPPort: %v", err)
	}
	defer conn.Close()
	got, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("ReadAll: %v", err)
	}
	if want := "Hello without netmon\n"; string(got) != want {
		t.Errorf("got %q; want %q", got, want)
	}
}

// TestClientRestartSameKey checks that when a client process restarts
// with the same node key, the server stops using the old process's
// direct UDP path as soon as the new process's meow arrives. The server
// used to keep that path, so its WireGuard handshake response could go
// to a dead port and the new client waited for the handshake retry,
// about 5 s.
func TestClientRestartSameKey(t *testing.T) {
	t.Parallel()

	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	s := &Server{Key: key.NewNode(), Logf: mkLogger(t, "server"), Region: reg}
	t.Cleanup(func() { s.Close() })
	s.OnTCP = func(port uint16) func(net.Conn) {
		if port != 80 {
			return nil
		}
		return func(c net.Conn) {
			io.WriteString(c, "hello\n")
			c.Close()
		}
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}

	dial := func(c *Client, timeout time.Duration) (time.Duration, error) {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		t0 := time.Now()
		conn, err := c.DialTCPPort(ctx, 80)
		if err != nil {
			return 0, err
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(timeout))
		got, err := io.ReadAll(conn)
		if err != nil {
			return 0, err
		}
		if string(got) != "hello\n" {
			return 0, fmt.Errorf("read %q; want %q", got, "hello\n")
		}
		return time.Since(t0), nil
	}

	nodeKey := key.NewNode()

	// serverPath reports the direct address the server uses for nodeKey,
	// or "" if it sends over DERP.
	serverPath := func() string {
		if ps, ok := s.Status().Peer[nodeKey.Public()]; ok {
			return ps.CurAddr
		}
		return ""
	}
	// waitDirect waits until c and the server both use a direct path and
	// returns the server's address for c.
	waitDirect := func(c *Client) string {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			res, err := c.DiscoPing(ctx)
			cancel()
			if err == nil && res.Endpoint != "" {
				if p := serverPath(); p != "" {
					return p
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("no direct path both ways (last ping %+v, %v; server path %q)", res, err, serverPath())
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	prev := &Client{Server: s.TailcatAddr(), Key: nodeKey, Logf: mkLogger(t, "client0")}
	t.Cleanup(func() { prev.Close() })
	PingForTest(t, s, prev)
	if _, err := dial(prev, 10*time.Second); err != nil {
		t.Fatalf("client0: %v", err)
	}

	// Restart twice, so the second restart replaces a client that was
	// itself a restart.
	for i := 1; i <= 2; i++ {
		oldPath := waitDirect(prev)

		// Another meow from the same Client, like a retry or a later
		// Ping, must keep the direct path.
		MeowForTest(t, s, prev)
		if p := serverPath(); p == "" {
			t.Errorf("client%d: a repeated meow from the same Client dropped its direct path %s", i-1, oldPath)
		}

		prev.Close()
		// WireGuard rounds handshake timestamps down to about 16.8 ms and
		// rejects one that isn't newer than the last from the same key
		// as a replay. A real process restart takes longer than that.
		time.Sleep(50 * time.Millisecond)

		name := fmt.Sprintf("client%d", i)
		c := &Client{Server: s.TailcatAddr(), Key: nodeKey, Logf: mkLogger(t, name)}
		t.Cleanup(func() { c.Close() })

		// Hand the new process's meow to the server before the client goes
		// on the network. Once it is up, the client advertises its endpoints,
		// and on a fast machine the server can find the new path that way
		// before the first dial, which hides the bug. Here only the meow can
		// make the server drop the previous process's path.
		MeowForTest(t, s, c)
		if p := serverPath(); p == oldPath {
			t.Errorf("%s: after the new process's meow, the server still sends to the previous process at %s", name, p)
		}

		PingForTest(t, s, c)
		d, err := dial(c, 10*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		t.Logf("%s dialed in %v", name, d)
		prev = c
	}
}

// TestCloseWithManyTimeWaitEndpoints checks that Server.Close and
// Client.Close return promptly when the netstack holds more TCP
// endpoints in TIME-WAIT than its 512-packet outbound queue. Before
// tailscale/tailscale#21668, netstack.Impl.Close blocked forever
// there (tailscale/tailcat#151).
func TestCloseWithManyTimeWaitEndpoints(t *testing.T) {
	t.Parallel()

	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	reg := dm.Regions[1]
	if reg == nil {
		t.Fatal("no region 1 in derpmap")
	}

	clientKey := key.NewNode()
	s := &Server{
		Logf:           mkLogger(t, "server"),
		Region:         reg,
		AllowClient:    func(k key.NodePublic) bool { return k == clientKey.Public() },
		ServedTCPPorts: []filter.PortRange{{First: 80, Last: 80}},
		OnTCP: func(port uint16) func(net.Conn) {
			if port != 80 {
				return nil
			}
			// Closing first puts the server's endpoint in TIME-WAIT.
			return func(conn net.Conn) { conn.Close() }
		},
	}
	if err := s.Start(); err != nil {
		t.Fatalf("server Start: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	c := &Client{Server: s.TailcatAddr(), Key: clientKey, Logf: mkLogger(t, "client")}
	t.Cleanup(func() { c.Close() })
	PingForTest(t, s, c)

	st := tcpipStackOf(s.lb.ns)
	var got tcpip.TCPTimeWaitTimeoutOption
	if err := st.TransportProtocolOption(tcp.ProtocolNumber, &got); err != nil {
		t.Fatalf("getting TIME-WAIT timeout: %v", err)
	}
	if time.Duration(got) != tcpTimeWaitTimeout {
		t.Errorf("TIME-WAIT timeout = %v; want %v", time.Duration(got), tcpTimeWaitTimeout)
	}
	// Restore gVisor's default for this test so no endpoint leaves
	// TIME-WAIT before Close, however slowly the dials below go.
	long := tcpip.TCPTimeWaitTimeoutOption(tcp.DefaultTCPTimeWaitTimeout)
	if err := s.lb.ns.SetTransportProtocolOption(tcp.ProtocolNumber, &long); err != nil {
		t.Fatalf("setting TIME-WAIT timeout: %v", err)
	}

	const numConns = 600 // more than netstack's 512-packet outbound queue
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// A dial whose ephemeral port matches a server endpoint still in
	// TIME-WAIT has its SYN dropped (gvisor/gvisor#15013), so bound each
	// dial and retry on failure until numConns connections complete.
	var completed atomic.Int64
	var wg sync.WaitGroup
	for range 32 { // dial concurrency
		wg.Go(func() {
			for completed.Load() < numConns && ctx.Err() == nil {
				dctx, dcancel := context.WithTimeout(ctx, 2*time.Second)
				conn, err := c.DialTCPPort(dctx, 80)
				dcancel()
				if err != nil {
					continue
				}
				// Wait for the server's FIN so the server closed first.
				_, err = io.Copy(io.Discard, conn)
				conn.Close()
				if err == nil {
					completed.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if n := completed.Load(); n < numConns {
		t.Fatalf("completed %d connections; want %d", n, numConns)
	}

	timeWait := func() (n int) {
		for _, ep := range st.RegisteredEndpoints() {
			if se, ok := ep.(interface{ State() uint32 }); ok && tcp.EndpointState(se.State()) == tcp.StateTimeWait {
				n++
			}
		}
		return n
	}
	// The server endpoints enter TIME-WAIT once they process the
	// client's FIN, which may lag the client's Close.
	for timeWait() < numConns {
		if ctx.Err() != nil {
			t.Fatalf("got %d server endpoints in TIME-WAIT; want %d", timeWait(), numConns)
		}
		time.Sleep(10 * time.Millisecond)
	}

	closed := make(chan error, 2)
	go func() { closed <- s.Close() }()
	go func() { closed <- c.Close() }()
	for range 2 {
		select {
		case err := <-closed:
			if err != nil {
				t.Errorf("Close: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("Close hung with many TCP endpoints in TIME-WAIT")
		}
	}
}
