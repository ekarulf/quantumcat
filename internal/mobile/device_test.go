package mobile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"os"
	"testing"

	"github.com/tailscale/wireguard-go/tun"
)

func testDevice(t *testing.T) *Device {
	t.Helper()
	d := newDevice(netip.MustParseAddr("fd7a:7163:6174::1"), netip.MustParseAddr("fd7a:7163:6174::2"))
	t.Cleanup(func() { d.Close() })
	return d
}

// A structurally valid TCP packet. The test stack in session_test.go covers
// the actual transport checksums and sequence numbers.
func tcpPacket(src, dst [16]byte, size int) []byte {
	p := make([]byte, size)
	p[0], p[6], p[7], p[52] = 0x60, 6, 64, 0x50
	binary.BigEndian.PutUint16(p[4:6], uint16(size-40))
	copy(p[8:24], src[:])
	copy(p[24:40], dst[:])
	return p
}

func TestDeviceRejectsUnrelatedTraffic(t *testing.T) {
	d := testDevice(t)
	for name, change := range map[string]func([]byte){
		"other IP version": func(p []byte) { p[0] = 0x40 },
		"wrong length":     func(p []byte) { p[5]++ },
		"UDP":              func(p []byte) { p[6] = 17 },
		"IPv6 fragment":    func(p []byte) { p[6] = 44 },
		"wrong source":     func(p []byte) { p[23]++ },
		"wrong target":     func(p []byte) { p[39]++ },
		"short TCP header": func(p []byte) { p[52] = 0x40 },
		"long TCP header":  func(p []byte) { p[52] = 0xf0 },
	} {
		out, in := tcpPacket(d.local, d.remote, 60), tcpPacket(d.remote, d.local, 60)
		change(out)
		change(in)
		if d.Send(out) {
			t.Errorf("sent %s", name)
		}
		n, err := d.Write([][]byte{in}, 0)
		if err != nil || n != 1 || len(d.toOS) != 0 {
			t.Fatalf("failed to discard inbound %s: n=%d err=%v", name, n, err)
		}
	}
	if d.Send(nil) || d.Send(tcpPacket(d.local, d.remote, MTU+1)) ||
		d.Send(tcpPacket(d.remote, d.local, 60)) {
		t.Fatal("accepted a truncated, oversized, or reversed packet")
	}
}

func TestDevicePacketOwnershipAndBatching(t *testing.T) {
	d := testDevice(t)
	if d.BatchSize() < 2 {
		t.Fatal("single-packet WireGuard receive slab truncates the iOS bootstrap")
	}
	const gap = tun.ReadPacketSpacing
	out := tcpPacket(d.local, d.remote, MTU)
	want := bytes.Clone(out)
	if !d.Send(out) || !d.Send(out) {
		t.Fatal("dropped a valid packet")
	}
	clear(out) // Swift can reuse its buffer as soon as Send returns.
	slab := make([]byte, 2*MTU+3*gap)
	packets := make([]tun.ReadPacket, d.BatchSize())
	if _, err := d.Read(slab[:MTU], packets); !errors.Is(err, tun.ErrTooManySegments) {
		t.Fatalf("short slab: %v", err)
	}
	n, err := d.Read(slab, packets)
	check(t, err)
	if n != 2 {
		t.Fatalf("read %d packets, want 2", n)
	}
	for i, p := range packets[:n] {
		if p.Offset != gap+i*(MTU+gap) || !bytes.Equal(slab[p.Offset:p.Offset+p.Size], want) {
			t.Fatalf("bad packet or TUN spacing at %d", i)
		}
	}
	reply := tcpPacket(d.remote, d.local, 80)
	fromWG := append(make([]byte, gap), reply...)
	if _, err := d.Write([][]byte{fromWG}, len(fromWG)+1); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("bad write offset: %v", err)
	}
	n, err = d.Write([][]byte{fromWG}, gap)
	check(t, err)
	clear(fromWG)
	buf := make([]byte, MTU)
	if n != 1 || d.Receive(buf[:MTU-1]) != 0 || len(d.toOS) != 1 {
		t.Fatal("short Receive dropped the reply")
	}
	if !bytes.Equal(buf[:d.Receive(buf)], reply) {
		t.Fatal("reply changed after WireGuard reused its buffer")
	}
}

func TestDeviceBackpressureAndShutdown(t *testing.T) {
	d := testDevice(t)
	out := tcpPacket(d.local, d.remote, 60)
	in := [][]byte{tcpPacket(d.remote, d.local, 60)}
	for i := range queueDepth + 1 {
		if d.Send(out) != (i < queueDepth) {
			t.Fatalf("unexpected queue acceptance at %d", i)
		}
		_, err := d.Write(in, 0)
		check(t, err)
	}
	if len(d.toOS) != queueDepth {
		t.Fatal("incorrect return queue limit")
	}
	check(t, d.Close())
	if d.Send(out) || d.Receive(make([]byte, MTU)) != 0 {
		t.Fatal("sent or received after shutdown")
	}
	if _, err := d.Read(make([]byte, 2*MTU), make([]tun.ReadPacket, d.BatchSize())); !errors.Is(err, io.EOF) {
		t.Fatalf("read after shutdown: %v", err)
	}
	if _, err := d.Write(in, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("write after shutdown: %v", err)
	}
}
