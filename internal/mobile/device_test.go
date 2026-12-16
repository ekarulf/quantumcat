package mobile

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/proxy"
	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/net/packet"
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
		"malformed UDP":    func(p []byte) { p[6] = 17 },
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

func TestDevicePacketOwnershipAndReadSize(t *testing.T) {
	d := testDevice(t)
	if got := d.BatchSize(); got != 2 {
		t.Fatalf("BatchSize = %d, want 2 for the iOS DERP bootstrap", got)
	}
	const gap = tun.ReadPacketSpacing
	out := tcpPacket(d.local, d.remote, MTU)
	for i := range 2 {
		out[MTU-1] = byte(i + 1)
		if !d.Send(out) {
			t.Fatal("dropped a valid packet")
		}
	}
	clear(out) // Swift can reuse its buffer as soon as Send returns.
	slab := make([]byte, 2*MTU+3*gap)
	packets := make([]tun.ReadPacket, d.BatchSize())
	if _, err := d.Read(slab[:MTU], packets); !errors.Is(err, tun.ErrTooManySegments) {
		t.Fatalf("short slab: %v", err)
	}
	if _, err := d.Read(slab, nil); !errors.Is(err, tun.ErrTooManySegments) {
		t.Fatalf("no packet descriptors: %v", err)
	}
	want := tcpPacket(d.local, d.remote, MTU)
	for i := range 2 {
		if got := len(d.toWG); got != 2-i {
			t.Fatalf("queued packets before read %d = %d, want %d", i, got, 2-i)
		}
		n, err := d.Read(slab, packets)
		check(t, err)
		if n != 1 {
			t.Fatalf("read %d packets, want 1", n)
		}
		p := packets[0]
		// wireguard-go's small pool must fit the entire read, including spacing.
		if end := p.Offset + p.Size + gap; end > 2048 {
			t.Fatalf("read needs %d bytes, exceeds WireGuard's 2048-byte pool", end)
		}
		want[MTU-1] = byte(i + 1)
		if p.Offset != gap || !bytes.Equal(slab[p.Offset:p.Offset+p.Size], want) {
			t.Fatalf("bad packet or TUN spacing at %d", i)
		}
	}
	reply := tcpPacket(d.remote, d.local, 80)
	fromWG := append(make([]byte, gap), reply...)
	if _, err := d.Write([][]byte{fromWG}, len(fromWG)+1); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatalf("bad write offset: %v", err)
	}
	n, err := d.Write([][]byte{fromWG}, gap)
	check(t, err)
	clear(fromWG)
	buf := make([]byte, ReceiveMTU)
	if n != 1 || d.Receive(buf[:ReceiveMTU-1]) != 0 || len(d.toOS) != 1 {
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
	if d.Send(out) || d.Receive(make([]byte, ReceiveMTU)) != 0 {
		t.Fatal("sent or received after shutdown")
	}
	if _, err := d.Read(make([]byte, 2*MTU), make([]tun.ReadPacket, d.BatchSize())); !errors.Is(err, io.EOF) {
		t.Fatalf("read after shutdown: %v", err)
	}
	if _, err := d.Write(in, 0); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("write after shutdown: %v", err)
	}
}

func echoPacket(src, dst [16]byte, typ packet.ICMP6Type, body []byte) []byte {
	h := packet.ICMP6Header{
		IP6Header: packet.IP6Header{Src: netip.AddrFrom16(src), Dst: netip.AddrFrom16(dst)},
		Type:      typ,
	}
	p := packet.Generate(h, body)
	// The pinned packet generator pads odd ICMPv6 payloads at the wrong end.
	if len(body)%2 != 0 {
		clear(p[42:44])
		binary.BigEndian.PutUint16(p[42:], ^transportChecksum(p))
	}
	return p
}

func TestDeviceEchoValidation(t *testing.T) {
	for _, translated := range []bool{false, true} {
		d := testDevice(t)
		if translated {
			d.system[15] = 3
		}
		body := []byte{0x12, 0x34, 0, 1, 'o', 'k'}
		request := echoPacket(d.system, d.remote, packet.ICMP6EchoRequest, body)
		reply := echoPacket(d.remote, d.local, packet.ICMP6EchoReply, body)
		write := func(p ...[]byte) {
			t.Helper()
			n, err := d.Write(p, 0)
			check(t, err)
			if n != len(p) {
				t.Fatalf("wrote %d of %d packets", n, len(p))
			}
		}
		write(reply) // unsolicited
		badRequest := bytes.Clone(request)
		badRequest[42]++
		badCode := packet.ICMP6Header{
			IP6Header: packet.IP6Header{Src: netip.AddrFrom16(d.system), Dst: netip.AddrFrom16(d.remote)},
			Type:      packet.ICMP6EchoRequest,
			Code:      1,
		}
		for name, p := range map[string][]byte{
			"bad checksum":          badRequest,
			"nonzero code":          packet.Generate(badCode, body),
			"outbound reply":        echoPacket(d.system, d.remote, packet.ICMP6EchoReply, body),
			"neighbor solicitation": echoPacket(d.system, d.remote, 135, body),
			"short header":          echoPacket(d.system, d.remote, packet.ICMP6EchoRequest, body[:2]),
			"oversized request":     echoPacket(d.system, d.remote, packet.ICMP6EchoRequest, make([]byte, MTU-44+1)),
		} {
			if d.Send(p) {
				t.Errorf("accepted ICMPv6 %s (translated=%t)", name, translated)
			}
		}
		if !d.Send(request) || len(d.toWG) != 1 || len(d.toOS) != 0 {
			t.Fatal("expected exactly one request and no local reply")
		}
		clear(request)
		if !bytes.Equal(<-d.toWG, echoPacket(d.local, d.remote, packet.ICMP6EchoRequest, body)) {
			t.Fatal("incorrect echo request on the wire")
		}
		badReply := bytes.Clone(reply)
		badReply[42]++
		write(badReply, echoPacket(d.remote, d.local, packet.ICMP6EchoRequest, body),
			echoPacket(d.remote, d.local, 134, body), // router advertisement
			echoPacket(d.remote, d.local, packet.ICMP6EchoReply, body[:4]))
		if len(d.toOS) != 0 {
			t.Fatal("delivered unsolicited, corrupt, or unrelated ICMPv6")
		}
		write(reply, reply)
		clear(reply)
		if len(d.toOS) != 1 || !bytes.Equal(<-d.toOS, echoPacket(d.remote, d.system, packet.ICMP6EchoReply, body)) {
			t.Fatal("expected one intact echo reply to the system address")
		}
	}
}

func TestDeviceEchoWindow(t *testing.T) {
	d := testDevice(t)
	for i := range len(d.echo) + 1 {
		body := []byte{0, 1, 0, byte(i)}
		if !d.Send(echoPacket(d.local, d.remote, packet.ICMP6EchoRequest, body)) {
			t.Fatal("dropped echo request")
		}
		<-d.toWG
	}
	d.echo[1].sent = time.Now().Add(-time.Minute)
	reply := func(seq byte) []byte {
		return echoPacket(d.remote, d.local, packet.ICMP6EchoReply, []byte{0, 1, 0, seq})
	}
	_, err := d.Write([][]byte{reply(0), reply(1), reply(3), reply(2)}, 0)
	check(t, err)
	if len(d.toOS) != 2 || !bytes.Equal(<-d.toOS, reply(3)) || !bytes.Equal(<-d.toOS, reply(2)) {
		t.Fatal("expected only unexpired replies, in arrival order")
	}
}

// Use a different packet implementation to cross-check the adapter's
// checksums. A calculated UDP checksum of zero is transmitted as all ones.
func udpPacket(src, dst [16]byte, sport, dport uint16, payload []byte) []byte {
	h := packet.UDP6Header{
		IP6Header: packet.IP6Header{Src: netip.AddrFrom16(src), Dst: netip.AddrFrom16(dst), IPID: 42},
		SrcPort:   sport, DstPort: dport,
	}
	p := packet.Generate(h, payload)
	if binary.BigEndian.Uint16(p[46:48]) == 0 {
		binary.BigEndian.PutUint16(p[46:48], 0xffff)
	}
	return p
}

func TestDeviceUDPValidation(t *testing.T) {
	d := testDevice(t)
	p := udpPacket(d.local, d.remote, 50505, 1, []byte("hello"))
	for name, change := range map[string]func([]byte){
		"fragment":          func(b []byte) { b[6] = 44 },
		"UDP length":        func(b []byte) { b[45]++ },
		"missing checksum":  func(b []byte) { clear(b[46:48]) },
		"corrupted payload": func(b []byte) { b[48] ^= 1 },
	} {
		b := bytes.Clone(p)
		change(b)
		if d.Send(b) {
			t.Errorf("accepted %s", name)
		}
	}
	if d.Send(udpPacket(d.local, d.remote, 0, 1, nil)) ||
		d.Send(udpPacket(d.local, d.remote, 1, 0, nil)) ||
		d.Send(udpPacket(d.local, d.remote, 1, 1, make([]byte, 1233))) || len(d.udp) != 0 {
		t.Fatal("created state for an invalid UDP packet")
	}
	// Port 1 is reserved on TCP only. Verify datagram IDs and framing,
	// including odd lengths and an application payload starting with QUD1.
	var previous uint64
	for i, payload := range [][]byte{nil, []byte("QUD1!")} {
		if !d.Send(udpPacket(d.local, d.remote, 50505, 1, payload)) || len(d.toWG) != 1 {
			t.Fatal("expected one outgoing UDP frame")
		}
		got := <-d.toWG
		id := binary.BigEndian.Uint64(got[52:60])
		if i > 0 && id != previous+1 {
			t.Fatal("datagram IDs did not advance on the same flow")
		}
		previous = id
		frame := binary.BigEndian.AppendUint64([]byte("QUD1"), id)
		frame = binary.BigEndian.AppendUint16(frame, uint16(len(payload)))
		frame = binary.BigEndian.AppendUint16(frame, 0)
		want := udpPacket(d.local, d.remote, 50505, 1, append(frame, payload...))
		if !bytes.Equal(got, want) {
			t.Fatal("unexpected QUD1 packet, ports, or checksum")
		}
	}
}

func TestDeviceUDPReplyIsolation(t *testing.T) {
	d := testDevice(t)
	const local = 50100
	// Force two services to send the same reply ID on the same local port.
	// Both must be reassembled independently, including out-of-order arrivals.
	fragment := func(service, index uint16, data []byte) []byte {
		b := binary.BigEndian.AppendUint64([]byte("QUD1"), 42)
		b = binary.BigEndian.AppendUint16(b, 1057)
		b = binary.BigEndian.AppendUint16(b, index)
		return udpPacket(d.remote, d.local, service, local, append(b, data...))
	}
	a, b := bytes.Repeat([]byte{0xaa}, 1057), bytes.Repeat([]byte{0xbb}, 1057)
	first, last := fragment(53, 0, a[:1056]), fragment(53, 1, a[1056:])
	_, err := d.Write([][]byte{first, last}, 0)
	check(t, err)
	if len(d.udp) != 0 || len(d.toOS) != 0 {
		t.Fatal("unsolicited inbound datagram opened a flow")
	}
	for _, service := range []uint16{53, 65535} {
		if !d.Send(udpPacket(d.local, d.remote, local, service, nil)) {
			t.Fatal("failed to start flow")
		}
	}
	corrupt := bytes.Clone(first)
	corrupt[len(corrupt)-1]++
	_, err = d.Write([][]byte{last, corrupt, fragment(65535, 0, b[:1056]), last}, 0)
	check(t, err)
	if len(d.toOS) != 0 {
		t.Fatal("accepted corrupt, partial, or cross-service reply")
	}
	_, err = d.Write([][]byte{first, fragment(65535, 1, b[1056:])}, 0)
	check(t, err)
	if len(d.toOS) != 2 || !bytes.Equal(<-d.toOS, udpPacket(d.remote, d.local, 53, local, a)) ||
		!bytes.Equal(<-d.toOS, udpPacket(d.remote, d.local, 65535, local, b)) {
		t.Fatal("incorrect reassembly or checksum")
	}
	d.udp[udpPorts{local, 53}].last = time.Now().Add(-proxy.DefaultUDPIdleTimeout)
	_, err = d.Write([][]byte{first, last}, 0)
	check(t, err)
	if len(d.toOS) != 0 || len(d.udp) != 1 {
		t.Fatal("expired flow accepted replies")
	}
}

func TestDeviceUDPReplySize(t *testing.T) {
	d := testDevice(t)
	d.system[15] = 3 // translate the reply to the shared tunnel address
	const client, service = 50000, 60001
	if !d.Send(udpPacket(d.system, d.remote, client, service, []byte{1})) {
		t.Fatal("failed to start UDP flow")
	}
	<-d.toWG
	server := proxy.NewUDPFramer(proxy.MaxUDPDatagram)
	buf := make([]byte, ReceiveMTU)
	for _, size := range []int{1232, 1233, 1252, 1452, 1453, 64} {
		data := bytes.Repeat([]byte{0xab}, size)
		_, err := server.Encode(data, func(frame []byte) (int, error) {
			in := udpPacket(d.remote, d.local, service, client, frame)
			_, err := d.Write([][]byte{in}, 0)
			return len(frame), err
		})
		check(t, err)
		if size > ReceiveMTU-udpOffset {
			if len(d.toOS) != 0 {
				t.Fatalf("delivered oversized %d-byte reply", size)
			}
			continue
		}
		if len(d.toOS) != 1 || d.Receive(buf[:MTU]) != 0 || len(d.toOS) != 1 {
			t.Fatalf("expected one intact %d-byte reply after a short read", size)
		}
		got := buf[:d.Receive(buf)]
		if !bytes.Equal(got, udpPacket(d.remote, d.system, service, client, data)) {
			t.Fatalf("incorrect %d-byte reply, checksum or address translation", size)
		}
	}
}

func TestDeviceUDPQueueAndFlowLimits(t *testing.T) {
	d := testDevice(t)
	for range queueDepth - 1 {
		d.Send(tcpPacket(d.local, d.remote, 60))
	}
	if d.Send(udpPacket(d.local, d.remote, 100, 200, make([]byte, 1232))) ||
		len(d.toWG) != queueDepth-1 || len(d.udp) != 0 {
		t.Fatal("partially enqueued a two-frame datagram")
	}
	for len(d.toWG) > 0 {
		<-d.toWG
	}
	for i := range proxy.MaxUDPFlows {
		if !d.Send(udpPacket(d.local, d.remote, uint16(i+1), 53, nil)) {
			t.Fatalf("rejected flow %d", i+1)
		}
		<-d.toWG
	}
	newFlow := udpPacket(d.local, d.remote, 65000, 53, nil)
	if d.Send(newFlow) {
		t.Fatal("flow cap exceeded")
	}
	d.udp[udpPorts{1, 53}].last = time.Now().Add(-proxy.DefaultUDPIdleTimeout)
	if !d.Send(newFlow) || len(d.udp) != proxy.MaxUDPFlows {
		t.Fatal("did not reclaim idle flow")
	}
	check(t, d.Close())
	if len(d.udp) != 0 || d.Send(newFlow) {
		t.Fatal("retained UDP state after shutdown")
	}
}
