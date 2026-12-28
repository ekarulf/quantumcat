package transport

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tailscale/wireguard-go/conn"
	"github.com/tailscale/wireguard-go/conn/bindtest"
	"github.com/tailscale/wireguard-go/device"
	"github.com/tailscale/wireguard-go/tun/tuntest"
	"tailscale.com/net/packet"
	"tailscale.com/types/key"
)

type handshakeCount struct{ atomic.Int64 }

func (c *handshakeCount) Add(n int64) { c.Int64.Add(n) }

// delayBind wraps one side of an in-memory ChannelBind (batch size one).
// Delay selected packets for delivery exactly once, without changing them.
// The test changes the delay and reads results only between synctest.Wait calls.
type delayBind struct {
	conn.Bind
	delay    byte
	pending  []func() error
	receiver uint32
}

func (b *delayBind) Send(bufs [][]byte, ep conn.Endpoint, offset int) error {
	msg := bufs[0][offset:]
	if msg[0] == device.MessageTransportType && len(msg) > device.MessageKeepaliveSize {
		b.receiver = binary.LittleEndian.Uint32(msg[device.MessageTransportOffsetReceiver:])
	}
	if msg[0] == b.delay {
		saved := bytes.Clone(msg)
		b.pending = append(b.pending, func() error { return b.Bind.Send([][]byte{saved}, ep, 0) })
		return nil
	}
	return b.Bind.Send(bufs, ep, offset)
}

// TestWireGuardTrafficTransition exercises the pinned library calls behind
// renewal, separately from qcat's TCP and UDP continuity tests. Start from a
// quiescent session so no earlier handshake can complete after the PSK update.
func TestWireGuardTrafficTransition(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		binds := bindtest.NewChannelBinds()
		link := &delayBind{Bind: binds[0]}
		binds[0] = link
		tuns := [2]*tuntest.ChannelTUN{tuntest.NewChannelTUN(), tuntest.NewChannelTUN()}
		nodes := [2]key.NodePrivate{key.NewNode(), key.NewNode()}
		ips := [2]netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
		var devs [2]*device.Device
		var peers [2]*device.Peer
		var initiated, confirmed handshakeCount
		metrics := device.Metrics{HandshakeInitiatorCompleted: &initiated, HandshakeResponderCompleted: &confirmed}
		for i := range devs {
			d := device.NewDevice(tuns[i].TUN(), binds[i], device.NewLogger(device.LogLevelSilent, ""), device.WithMetrics(metrics))
			defer d.Close()
			devs[i] = d
			if err := d.SetPrivateKey(nodes[i].Raw32()); err != nil {
				t.Fatal(err)
			}
			remote := nodes[1-i].Public().Raw32()
			cfg := fmt.Sprintf("public_key=%x\nallowed_ip=%s/32\nendpoint=127.0.0.1:%d\n", remote, ips[1-i], i+1)
			if err := d.IpcSet(cfg); err != nil {
				t.Fatal(err)
			}
			if err := d.Up(); err != nil {
				t.Fatal(err)
			}
			peers[i] = d.LookupPeer(remote)
		}
		synctest.Wait()
		install := func() {
			var psk device.NoisePresharedKey
			rand.Read(psk[:])
			for _, p := range peers {
				p.SetPresharedKey(psk)
			}
		}
		generation := func(want int64) {
			t.Helper()
			if initiated.Load() != want || confirmed.Load() != want {
				t.Fatalf("initiator completed %d, responder confirmed %d, want %d", initiated.Load(), confirmed.Load(), want)
			}
		}
		flow := &packet.UDP4Header{IP4Header: packet.IP4Header{Src: ips[0], Dst: ips[1]}, SrcPort: 1234, DstPort: 5678}
		send := func(label string) uint32 {
			tuns[0].Outbound <- packet.Generate(flow, []byte(label))
			synctest.Wait()
			return link.receiver
		}
		receive := func(label string) {
			t.Helper()
			select {
			case got := <-tuns[1].Inbound:
				if !bytes.Equal(got, packet.Generate(flow, []byte(label))) {
					t.Fatalf("unexpected datagram, want %q", label)
				}
			default:
				t.Fatalf("missing datagram %q", label)
			}
			synctest.Wait()
		}
		deliver := func() {
			t.Helper()
			if len(link.pending) == 0 {
				t.Fatal("no delayed packet")
			}
			if err := link.pending[0](); err != nil {
				t.Fatal(err)
			}
			link.pending = link.pending[1:]
			synctest.Wait()
		}

		install()
		old := send("baseline")
		receive("baseline")
		generation(1)
		synctest.Sleep(device.RekeyTimeout + time.Millisecond)
		install()
		link.delay = device.MessageInitiationType
		devs[0].ScheduleHandshakeOnUserSend(nodes[1].Public().Raw32())
		if send("immediate") != old || len(link.pending) != 1 {
			t.Fatal("expected old traffic followed by a scheduled initiation")
		}
		receive("immediate")
		generation(1)

		link.delay = device.MessageTransportType
		if send("overlap") != old || send("retired") != old || len(link.pending) != 3 {
			t.Fatal("expected two old-generation datagrams during handshake delay")
		}
		synctest.Sleep(time.Second)
		generation(1)
		link.delay = 0
		deliver() // The only initiation after the PSK change.
		generation(2)
		current := send("renewed")
		receive("renewed")
		if current == old {
			t.Fatal("UDP traffic did not change receiver index after confirmation")
		}
		deliver()
		receive("overlap")

		// Cross the first generation's age limit while the second is still
		// usable. Delay a current packet as a positive control on the same link.
		link.delay = device.MessageTransportType
		if send("control") != current || len(link.pending) != 2 {
			t.Fatal("missing current-generation control")
		}
		link.delay = 0
		synctest.Sleep(device.RejectAfterTime - device.RekeyTimeout)
		deliver()
		select {
		case <-tuns[1].Inbound:
			t.Fatal("received an old-generation datagram past RejectAfterTime")
		default:
		}
		deliver()
		receive("control")
		generation(2)
	})
}
