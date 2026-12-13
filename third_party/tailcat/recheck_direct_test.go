package tailcat

import (
	"context"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"tailscale.com/disco"
	"tailscale.com/envknob"
	"tailscale.com/tstest"
	"tailscale.com/tstest/integration"
	"tailscale.com/types/key"
)

// Withdraw the sender's advertised endpoints using the same encrypted
// CallMeMaybe format as advertiseEndpoints. The sender's actual local
// endpoints don't change, so STUN has no reason to advertise them again.
func withdrawEndpoints(t *testing.T, from, to *locoBackend) {
	t.Helper()
	msg := (&disco.CallMeMaybe{}).AppendMarshal(nil)
	pkt := from.discoPublic().AppendTo([]byte(disco.Magic))
	shared := discoPrivateForNode(from.priv).Shared(to.discoPublic())
	pkt = append(pkt, shared.Seal(msg)...)
	sent, err := from.sys.MagicSock.Get().SendDERPPacketTo(to.pub, from.derpRegionID(), pkt)
	if err != nil || !sent {
		t.Fatalf("withdraw endpoints: sent=%t, err=%v", sent, err)
	}
}

func TestRecheckDirectPreservesTCP(t *testing.T) {
	// Advertise only the loopback endpoint learned from our local STUN server.
	envknob.SetenvForTest(t, "TS_DEBUG_OMIT_LOCAL_ADDRS", "true")
	dm := integration.RunDERPAndSTUN(t, mkLogger(t, "derpstun"), "127.0.0.1")
	s := &Server{Key: key.NewNode(), Logf: mkLogger(t, "server"), Region: dm.Regions[1]}
	s.OnTCP = func(uint16) func(net.Conn) {
		return func(c net.Conn) { defer c.Close(); io.Copy(c, c) }
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := &Client{Server: s.TailcatAddr(), Logf: mkLogger(t, "client")}
	if c.IsDirect() || c.RecheckDirect() {
		t.Fatal("unstarted client reported a direct path or scheduled a retry")
	}
	defer func() {
		c.Close()
		if c.IsDirect() || c.RecheckDirect() {
			t.Error("closed client reported a direct path or scheduled a retry")
		}
	}()
	PingForTest(t, s, c)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	conn, err := c.DialTCPPort(ctx, 80)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	echo := func(message string) {
		t.Helper()
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, message); err != nil {
			t.Fatal(err)
		}
		reply := make([]byte, len(message))
		if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != message {
			t.Fatalf("echo %q: got %q, err=%v", message, reply, err)
		}
	}
	waitPath := func(direct bool) {
		t.Helper()
		err := tstest.WaitFor(5*time.Second, func() error {
			client := c.Status().Peer[s.Key.Public()]
			server := s.Status().Peer[c.PublicKey()]
			if client == nil || server == nil || client.Relay == "" || server.Relay == "" {
				return fmt.Errorf("missing peer or DERP region")
			}
			if (client.CurAddr != "") == direct && (server.CurAddr != "") == direct {
				return nil
			}
			return fmt.Errorf("want direct=%t, client=%q server=%q", direct, client.CurAddr, server.CurAddr)
		})
		if err != nil {
			t.Fatal(err)
		}
		if got := c.IsDirect(); got != direct {
			t.Fatalf("IsDirect = %t, want %t", got, direct)
		}
	}
	waitPath(true)
	echo("direct")
	if c.RecheckDirect() {
		t.Fatal("direct client scheduled a retry")
	}

	withdrawEndpoints(t, c.lb, s.lb)
	withdrawEndpoints(t, s.lb, c.lb)
	waitPath(false)
	echo("relayed")
	if err := c.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	if !c.RecheckDirect() {
		t.Fatal("relayed client did not schedule a retry")
	}
	waitPath(true)
	echo("restored")
}
