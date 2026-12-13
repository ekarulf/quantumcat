// Package mobile connects one authenticated qcat peer to a packet tunnel.
package mobile

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/tailscale/wireguard-go/tun"
)

const MTU = 1280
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
	mu  sync.Mutex
	udp map[udpPorts]*udpFlow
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

// Two also selects wireguard-go's batched receive slab. On iOS the single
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

// Only plain TCP and UDP between the two tunnel addresses. In particular,
// fragmented IP packets and extension headers are not QUD1 fragments.
func validPacket(p []byte, src, dst [16]byte) bool {
	if len(p) < 40 || len(p) > MTU || p[0]>>4 != 6 ||
		int(binary.BigEndian.Uint16(p[4:6])) != len(p)-40 ||
		!bytes.Equal(p[8:24], src[:]) || !bytes.Equal(p[24:40], dst[:]) {
		return false
	}
	switch p[6] {
	case 6:
		return len(p) >= 60 && p[52]>>4 >= 5 && int(p[52]>>4)*4 <= len(p)-40
	case udpProtocol:
		return validUDP(p)
	default:
		return false
	}
}

func transportChecksum(p []byte) uint16 {
	pseudo := tun.PseudoHeaderChecksum(p[6], p[8:24], p[24:40], uint16(len(p)-40))
	return tun.Checksum(p[40:], pseudo)
}

// The ordinary single-peer path leaves TCP checksum validation to the
// receiving stack. When translating, verify the original segment before
// computing a new checksum so corrupt packets cannot be repaired in transit.
func (d *Device) copyTCP(p []byte, src, dst [16]byte) []byte {
	if d.system == d.local {
		return bytes.Clone(p)
	}
	if transportChecksum(p) != 0xffff {
		return nil
	}
	out := bytes.Clone(p)
	copy(out[8:24], src[:])
	copy(out[24:40], dst[:])
	clear(out[56:58])
	binary.BigEndian.PutUint16(out[56:58], ^transportChecksum(out))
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
	if !validPacket(p, d.system, d.remote) {
		return false
	}
	if p[6] == udpProtocol {
		return d.sendUDP(p, time.Now().Round(0))
	}
	p = d.copyTCP(p, d.local, d.remote)
	if p == nil {
		return false
	}
	select {
	case d.toWG <- p:
		return true
	default:
		return false
	}
}

// Receive waits for one return packet or shutdown. A full-sized destination
// is required. No queued packet is drained after cancellation.
func (d *Device) Receive(buf []byte) int {
	if len(buf) < MTU {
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

func (d *Device) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	const gap = tun.ReadPacketSpacing
	if len(packets) == 0 || len(slab) < MTU+2*gap {
		return 0, tun.ErrTooManySegments
	}
	offset := gap
	n := 0
	for n < min(len(packets), d.BatchSize()) && len(slab)-offset >= MTU+gap {
		var p []byte
		if n == 0 {
			select {
			case <-d.done:
				return 0, io.EOF
			case p = <-d.toWG:
			}
		} else {
			select {
			case p = <-d.toWG:
			default:
				return n, nil
			}
		}
		select {
		case <-d.done:
			return 0, io.EOF
		default:
		}
		packets[n] = tun.ReadPacket{Offset: offset, Size: copy(slab[offset:], p)}
		offset += len(p) + gap
		n++
	}
	return n, nil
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
		if !validPacket(p, d.remote, d.local) {
			continue
		}
		if p[6] == udpProtocol {
			p = d.receiveUDP(p, time.Now().Round(0))
		} else {
			p = d.copyTCP(p, d.remote, d.system)
		}
		if p == nil {
			continue
		}
		select {
		case d.toOS <- p:
		default:
		}
	}
	return len(bufs), nil
}
