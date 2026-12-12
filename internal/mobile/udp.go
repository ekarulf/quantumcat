package mobile

import (
	"encoding/binary"
	"time"

	"github.com/ekarulf/quantumcat/internal/proxy"
	"github.com/tailscale/wireguard-go/tun"
)

const (
	udpProtocol = 17
	udpOffset   = 40 + 8 // plain IPv6 and UDP headers
)

// A Device fixes the two IPv6 addresses. Keep both ports on the wire so
// qcat serve sees an independent flow for every client/service pair.
type udpPorts struct{ local, service uint16 }

type udpFlow struct {
	framer *proxy.UDPFramer
	last   time.Time
}

func (f *udpFlow) expired(now time.Time) bool {
	// Use wall time, including time spent asleep. Forget state on clock rollback.
	return now.Before(f.last) || now.Sub(f.last) >= proxy.DefaultUDPIdleTimeout
}

func udpChecksum(p []byte) uint16 {
	pseudo := tun.PseudoHeaderChecksum(udpProtocol, p[8:24], p[24:40], uint16(len(p)-40))
	return tun.Checksum(p[40:], pseudo)
}

func validUDP(p []byte) bool {
	return len(p) >= udpOffset &&
		binary.BigEndian.Uint16(p[40:42]) != 0 && binary.BigEndian.Uint16(p[42:44]) != 0 &&
		int(binary.BigEndian.Uint16(p[44:46])) == len(p)-40 &&
		binary.BigEndian.Uint16(p[46:48]) != 0 && udpChecksum(p) == 0xffff
}

// Preserve the original addresses, ports, and IPv6 metadata. Rebuild both
// lengths and the mandatory checksum because QUD1 changes the UDP payload.
func withUDPPayload(p, payload []byte) []byte {
	out := make([]byte, udpOffset+len(payload))
	copy(out[:44], p[:44])
	copy(out[udpOffset:], payload)
	size := uint16(len(out) - 40)
	binary.BigEndian.PutUint16(out[4:6], size)
	binary.BigEndian.PutUint16(out[44:46], size)
	sum := ^udpChecksum(out)
	if sum == 0 {
		sum = 0xffff
	}
	binary.BigEndian.PutUint16(out[46:48], sum)
	return out
}

// The caller holds d.mu. At MTU 1280 a 0–1232 byte payload takes one or
// two frames. Check the whole batch before opening a flow or enqueuing data.
func (d *Device) sendUDP(p []byte, now time.Time) bool {
	payload := p[udpOffset:]
	if proxy.UDPFrameCount(len(payload)) > cap(d.toWG)-len(d.toWG) {
		return false
	}
	ports := udpPorts{binary.BigEndian.Uint16(p[40:42]), binary.BigEndian.Uint16(p[42:44])}
	f := d.udp[ports]
	if f == nil || f.expired(now) {
		for key, old := range d.udp {
			if old.expired(now) {
				delete(d.udp, key)
			}
		}
		if len(d.udp) >= proxy.MaxUDPFlows {
			return false
		}
		f = &udpFlow{framer: proxy.NewUDPFramer(MTU - udpOffset)}
		d.udp[ports] = f
	}
	f.last = now
	_, err := f.framer.Encode(payload, func(frame []byte) (int, error) {
		d.toWG <- withUDPPayload(p, frame)
		return len(frame), nil
	})
	return err == nil
}

// Only a complete reply to a live client-initiated flow reaches iOS. The
// server picks independent datagram IDs, so they are scoped to the tuple.
func (d *Device) receiveUDP(p []byte, now time.Time) []byte {
	ports := udpPorts{binary.BigEndian.Uint16(p[42:44]), binary.BigEndian.Uint16(p[40:42])}
	f := d.udp[ports]
	if f == nil {
		return nil
	}
	if f.expired(now) {
		delete(d.udp, ports)
		return nil
	}
	payload, ok := f.framer.Decode(p[udpOffset:], now)
	if !ok {
		return nil
	}
	f.last = now
	return withUDPPayload(p, payload)
}
