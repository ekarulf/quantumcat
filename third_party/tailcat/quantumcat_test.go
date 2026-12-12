package tailcat

import (
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"tailscale.com/net/tstun"
	"tailscale.com/types/key"
)

func TestPacketDeviceRejectsClientDials(t *testing.T) {
	c := &Client{PacketDevice: tstun.NewFake()}
	defer c.PacketDevice.Close()
	ctx := t.Context()
	dst := netip.MustParseAddrPort("192.0.2.1:443")
	check := func(conn net.Conn, err error) {
		t.Helper()
		if conn != nil || !errors.Is(err, errPacketModeDial) {
			t.Fatalf("packet mode dial returned (%v, %v), want (nil, %v)", conn, err, errPacketModeDial)
		}
	}
	// Guard both lazy startup and the fast path after authentication.
	for _, up := range []bool{false, true} {
		c.upDone.Store(up)
		check(c.Dial(ctx, "tcp", dst.String()))
		check(c.DialTCP(ctx, dst))
		check(c.DialTCPPort(ctx, dst.Port()))
		check(c.DialUDP(ctx, dst))
		check(c.DialUDPPort(ctx, dst.Port()))
	}
}

func TestOldestSessionForIdentity(t *testing.T) {
	identity, other := [32]byte{1}, [32]byte{2}
	oldest := key.NewNode().Public()
	newer := key.NewNode().Public()
	unrelated := key.NewNode().Public()
	now := time.Now()
	owners := map[key.NodePublic][32]byte{oldest: identity, newer: identity, unrelated: other}
	installed := map[key.NodePublic]time.Time{
		oldest:    now.Add(-time.Minute),
		newer:     now,
		unrelated: now.Add(-time.Hour),
	}
	got, count := oldestSessionForIdentity(owners, installed, identity)
	if count != 2 || got != oldest {
		t.Fatalf("got oldest %v and count %d", got, count)
	}
}
