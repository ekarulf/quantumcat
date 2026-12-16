// Package mobile connects one authenticated qcat peer to a packet tunnel.
package mobile

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/net/packet"
	"tailscale.com/types/ipproto"
)

const MTU = 1280

// ReceiveMTU bounds complete IPv6 packets delivered to the system. A UDP
// reply can exceed the tunnel MTU after reassembly, e.g. an IPv4 Mosh
// server's 1,252-byte payload needs 1,300 bytes with IPv6 and UDP headers.
const ReceiveMTU = 1500

const queueDepth = 64

// Device is a bounded, descriptor-free IP device. Both Swift and WireGuard
// reuse their input buffers as soon as the call returns, so queues own copies.
type Device struct {
	local, remote [16]byte // authenticated WireGuard addresses for this session
	system        [16]byte // local address shared by the system packet tunnel
	toWG, toOS    chan []byte
	events        chan tun.Event
	done          chan struct{}
	once          sync.Once
	// Serialize producers so a multi-frame datagram can reserve queue space
	// as a unit. Neither blocking consumer (Read or Receive) takes this lock.
	mu       sync.Mutex
	udp      map[udpPorts]*udpFlow
	echo     [queueDepth]pendingEcho
	nextEcho int
	probe    *echoProbe // app measurement, separate from system ping6 requests
}

// Echo replies must return the identifier, sequence number and data verbatim.
// Keep only fingerprints of the most recent requests, bounded even under loss.
type pendingEcho struct {
	digest [sha256.Size]byte
	sent   time.Time
}

func (d *Device) acceptEchoReply(p []byte) bool {
	digest := sha256.Sum256(p[44:])
	// The envelope and checksum have already been verified. Consume the
	// app's matching reply here, without injecting it into the OS stack.
	if probe := d.probe; probe != nil && probe.digest == digest {
		if probe.received.IsZero() {
			probe.received = time.Now()
			close(probe.done)
		}
		return false
	}
	now := time.Now().Round(0)
	for i, req := range d.echo {
		if req.digest == digest && !now.Before(req.sent) && now.Sub(req.sent) < time.Minute {
			d.echo[i] = pendingEcho{}
			return true
		}
	}
	return false
}

var _ tun.Device = (*Device)(nil)

func newDevice(local, remote netip.Addr) *Device {
	d := &Device{
		local: local.As16(), remote: remote.As16(), system: local.As16(),
		toWG: make(chan []byte, queueDepth), toOS: make(chan []byte, queueDepth),
		events: make(chan tun.Event, 1), done: make(chan struct{}),
		udp: make(map[udpPorts]*udpFlow),
	}
	d.events <- tun.EventUp
	return d
}

// Two selects wireguard-go's batched receive slab. On iOS the single
// packet slab is too small for qcat's 6379-byte ServerHello over DERP.
func (d *Device) BatchSize() int           { return 2 }
func (d *Device) File() *os.File           { return nil }
func (d *Device) MTU() (int, error)        { return MTU, nil }
func (d *Device) Name() (string, error)    { return "qcat-packet-flow", nil }
func (d *Device) Events() <-chan tun.Event { return d.events }
func (d *Device) Close() error {
	d.once.Do(func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		close(d.done)
		close(d.events)
		d.udp = nil
	})
	return nil
}

// Only unfragmented TCP, UDP and client-initiated ICMPv6 echo between
// the two tunnel addresses. No IP extension headers or forwarded subnets.
func validPacket(p []byte, src, dst [16]byte, echoType packet.ICMP6Type) bool {
	if len(p) < 40 || len(p) > MTU || p[0]>>4 != 6 ||
		int(binary.BigEndian.Uint16(p[4:6])) != len(p)-40 ||
		!bytes.Equal(p[8:24], src[:]) || !bytes.Equal(p[24:40], dst[:]) {
		return false
	}
	switch p[6] {
	case byte(ipproto.TCP):
		return len(p) >= 60 && p[52]>>4 >= 5 && int(p[52]>>4)*4 <= len(p)-40
	case udpProtocol:
		return validUDP(p)
	case byte(ipproto.ICMPv6):
		return len(p) >= 48 && packet.ICMP6Type(p[40]) == echoType && p[41] == 0
	default:
		return false
	}
}

func transportChecksum(p []byte) uint16 {
	pseudo := tun.PseudoHeaderChecksum(p[6], p[8:24], p[24:40], uint16(len(p)-40))
	return tun.Checksum(p[40:], pseudo)
}

// Copy TCP or ICMPv6, checking the original checksum before any address
// translation. Only untranslated TCP defers validation to the receiving stack.
func (d *Device) copyTransport(p []byte, src, dst [16]byte) []byte {
	if (d.system != d.local || p[6] == byte(ipproto.ICMPv6)) && transportChecksum(p) != 0xffff {
		return nil
	}
	out := bytes.Clone(p)
	if d.system == d.local {
		return out
	}
	copy(out[8:24], src[:])
	copy(out[24:40], dst[:])
	offset := 56 // TCP checksum
	if p[6] == byte(ipproto.ICMPv6) {
		offset = 42
	}
	clear(out[offset : offset+2])
	binary.BigEndian.PutUint16(out[offset:], ^transportChecksum(out))
	return out
}

// Send is called by the system packet reader. Drop on overload instead of
// holding the Network Extension callback or growing queues without limit.
func (d *Device) Send(p []byte) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	select {
	case <-d.done:
		return false
	default:
	}
	if !validPacket(p, d.system, d.remote, packet.ICMP6EchoRequest) {
		return false
	}
	if p[6] == udpProtocol {
		return d.sendUDP(p, time.Now().Round(0))
	}
	// The producer lock reserves this slot until we enqueue the packet.
	if len(d.toWG) == cap(d.toWG) {
		return false
	}
	p = d.copyTransport(p, d.local, d.remote)
	if p == nil {
		return false
	}
	if p[6] == byte(ipproto.ICMPv6) {
		d.echo[d.nextEcho] = pendingEcho{sha256.Sum256(p[44:]), time.Now().Round(0)}
		d.nextEcho = (d.nextEcho + 1) % len(d.echo)
	}
	d.toWG <- p
	return true
}

// Receive waits for one return packet or shutdown. A full-sized destination
// is required. No queued packet is drained after cancellation.
func (d *Device) Receive(buf []byte) int {
	if len(buf) < ReceiveMTU {
		return 0
	}
	select {
	case <-d.done:
		return 0
	case p := <-d.toOS:
		select {
		case <-d.done:
			return 0
		default:
			return copy(buf, p)
		}
	}
}

// Read returns one packet so wireguard-go can move it into its 2 KiB pool
// before staging it for encryption. Two MTU-sized packets would keep the
// entire 128 KiB receive slab alive while waiting for keys.
func (d *Device) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	const gap = tun.ReadPacketSpacing
	if len(packets) == 0 || len(slab) < MTU+2*gap {
		return 0, tun.ErrTooManySegments
	}
	select {
	case <-d.done:
		return 0, io.EOF
	case p := <-d.toWG:
		select {
		case <-d.done:
			return 0, io.EOF
		default:
			packets[0] = tun.ReadPacket{Offset: gap, Size: copy(slab[gap:], p)}
			return 1, nil
		}
	}
}

func (d *Device) Write(bufs [][]byte, offset int) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i, b := range bufs {
		select {
		case <-d.done:
			return i, os.ErrClosed
		default:
		}
		if offset < 0 || offset > len(b) {
			return i, io.ErrShortBuffer
		}
		p := b[offset:]
		if !validPacket(p, d.remote, d.local, packet.ICMP6EchoReply) {
			continue
		}
		if p[6] == udpProtocol {
			p = d.receiveUDP(p, time.Now().Round(0))
		} else {
			p = d.copyTransport(p, d.remote, d.system)
		}
		if p == nil || (p[6] == byte(ipproto.ICMPv6) && !d.acceptEchoReply(p)) {
			continue
		}
		select {
		case d.toOS <- p:
		default:
		}
	}
	return len(bufs), nil
}
