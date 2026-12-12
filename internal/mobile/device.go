// Package mobile connects one authenticated qcat peer to a packet tunnel.
package mobile

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"sync"

	"github.com/tailscale/wireguard-go/tun"
)

const MTU = 1280
const queueDepth = 64

// Device is a bounded, descriptor-free IP device. Both Swift and WireGuard
// reuse their input buffers as soon as the call returns, so queues own copies.
type Device struct {
	local, remote [16]byte
	toWG, toOS    chan []byte
	events        chan tun.Event
	done          chan struct{}
	once          sync.Once
}

var _ tun.Device = (*Device)(nil)

func newDevice(local, remote netip.Addr) *Device {
	d := &Device{
		local: local.As16(), remote: remote.As16(),
		toWG: make(chan []byte, queueDepth), toOS: make(chan []byte, queueDepth),
		events: make(chan tun.Event, 1), done: make(chan struct{}),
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
	d.once.Do(func() { close(d.done); close(d.events) })
	return nil
}

// The first version transports plain IPv6 TCP only. In particular a native
// UDP payload must never be mistaken for a qcat QUD1 service datagram.
func validTCP(p []byte, src, dst [16]byte) bool {
	return len(p) >= 60 && len(p) <= MTU && p[0]>>4 == 6 && p[6] == 6 &&
		int(binary.BigEndian.Uint16(p[4:6])) == len(p)-40 &&
		p[52]>>4 >= 5 && int(p[52]>>4)*4 <= len(p)-40 &&
		bytes.Equal(p[8:24], src[:]) && bytes.Equal(p[24:40], dst[:])
}

// Send is called by the system packet reader. Drop on overload instead of
// holding the Network Extension callback or growing queues without limit.
func (d *Device) Send(p []byte) bool {
	select {
	case <-d.done:
		return false
	default:
	}
	if !validTCP(p, d.local, d.remote) {
		return false
	}
	select {
	case d.toWG <- bytes.Clone(p):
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
		if !validTCP(p, d.remote, d.local) {
			continue
		}
		select {
		case d.toOS <- bytes.Clone(p):
		default:
		}
	}
	return len(bufs), nil
}
