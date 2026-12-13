package mobile

import (
	"bytes"
	"context"
	"encoding/binary"
	"net/netip"
	"testing"
)

func TestSetSystemAddress(t *testing.T) {
	d := testDevice(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &Session{Device: d, ctx: ctx}
	local := netip.AddrFrom16(d.local).String()
	check(t, s.SetSystemAddress(local))
	for _, invalid := range []string{
		"", "127.0.0.1", "::1", "fd7a:7163:6175::1", "fd7a:7163:6174::3%en0",
		netip.AddrFrom16(d.remote).String(),
	} {
		if s.SetSystemAddress(invalid) == nil || d.system != d.local {
			t.Fatalf("accepted or applied invalid system address %q", invalid)
		}
	}
	const shared = "fd7a:7163:6174::3"
	check(t, s.SetSystemAddress(shared))
	s.started = true
	if s.SetSystemAddress(local) == nil || d.system == d.local {
		t.Fatal("changed address after startup")
	}
	s.started = false
	cancel()
	if s.SetSystemAddress(local) == nil || d.system == d.local {
		t.Fatal("changed address after shutdown")
	}
}

func TestDeviceTranslatedPackets(t *testing.T) {
	d := testDevice(t)
	system := netip.MustParseAddr("fd7a:7163:6174:face::55").As16()
	d.system = system
	tcp := func(src, dst [16]byte) []byte {
		p := tcpPacket(src, dst, 65)
		copy(p[60:], "hello")
		binary.BigEndian.PutUint16(p[56:58], ^transportChecksum(p))
		return p
	}
	corrupt := func(p []byte) []byte {
		p[len(p)-1] ^= 1
		return p
	}
	for _, invalid := range [][]byte{
		tcp(d.local, d.remote), tcp(system, d.local), corrupt(tcp(system, d.remote)),
		udpPacket(d.local, d.remote, 50000, 53, nil),
		corrupt(udpPacket(system, d.remote, 50000, 53, []byte("hello"))),
	} {
		if d.Send(invalid) {
			t.Fatal("sent packet with wrong address or invalid checksum")
		}
	}
	_, err := d.Write([][]byte{
		tcp(d.remote, system), tcp(system, d.local), corrupt(tcp(d.remote, d.local)),
	}, 0)
	check(t, err)
	if len(d.toOS) != 0 || len(d.toWG) != 0 || len(d.udp) != 0 {
		t.Fatal("invalid packet created a flow or entered a queue")
	}
	out := tcp(system, d.remote)
	if !d.Send(out) || !bytes.Equal(out, tcp(system, d.remote)) ||
		!bytes.Equal(<-d.toWG, tcp(d.local, d.remote)) {
		t.Fatal("outgoing TCP translation or buffer ownership failed")
	}
	in := tcp(d.remote, d.local)
	_, err = d.Write([][]byte{in}, 0)
	check(t, err)
	if !bytes.Equal(in, tcp(d.remote, d.local)) || len(d.toOS) != 1 ||
		!bytes.Equal(<-d.toOS, tcp(d.remote, system)) {
		t.Fatal("incoming TCP translation or buffer ownership failed")
	}

	payload := []byte("hello")
	out = udpPacket(system, d.remote, 50000, 53, payload)
	if !d.Send(out) || !bytes.Equal(out, udpPacket(system, d.remote, 50000, 53, payload)) {
		t.Fatal("outgoing UDP rejected or mutated")
	}
	wire := <-d.toWG
	frame := wire[udpOffset:]
	if !bytes.Equal(wire, udpPacket(d.local, d.remote, 50000, 53, frame)) {
		t.Fatal("wrong UDP wire address or checksum")
	}
	in = udpPacket(d.remote, d.local, 53, 50000, frame)
	_, err = d.Write([][]byte{udpPacket(d.remote, system, 53, 50000, frame),
		corrupt(bytes.Clone(in)), in}, 0)
	check(t, err)
	if !bytes.Equal(in, udpPacket(d.remote, d.local, 53, 50000, frame)) ||
		len(d.toOS) != 1 || !bytes.Equal(<-d.toOS, udpPacket(d.remote, system, 53, 50000, payload)) {
		t.Fatal("incoming UDP validation, translation or buffer ownership failed")
	}
}
