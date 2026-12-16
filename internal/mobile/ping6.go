package mobile

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"net/netip"
	"time"

	"tailscale.com/net/packet"
)

var errPingUnavailable = errors.New("ping6 unavailable")

type echoProbe struct {
	pendingEcho
	received time.Time
	done     chan struct{}
}

// Ping6 measures one ICMPv6 round trip to this session's authenticated
// address. Only a sent request with no timely reply returns DeadlineExceeded.
func (s *Session) Ping6() (time.Duration, error) {
	const timeout = time.Second
	d := s.Device
	// A fresh identifier, sequence and 128-bit nonce distinguish probes
	// from system pings and from late replies to earlier measurements.
	var body [4 + 16]byte
	rand.Read(body[:])
	request := packet.Generate(packet.ICMP6Header{
		IP6Header: packet.IP6Header{Src: netip.AddrFrom16(d.local), Dst: netip.AddrFrom16(d.remote)},
		Type:      packet.ICMP6EchoRequest,
	}, body[:])
	probe := &echoProbe{done: make(chan struct{})}
	probe.digest = sha256.Sum256(body[:])

	d.mu.Lock()
	if !s.canPing() || d.probe != nil || len(d.toWG) == cap(d.toWG) {
		d.mu.Unlock()
		return 0, errPingUnavailable
	}
	d.probe = probe
	probe.sent = time.Now()
	d.toWG <- request
	d.mu.Unlock()

	select {
	case <-probe.done:
	case <-time.After(time.Until(probe.sent.Add(timeout))):
	case <-d.done:
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	d.probe = nil
	if !s.canPing() {
		return 0, errPingUnavailable
	}
	// Measure at receipt even when the waiting worker wakes up late.
	rtt := probe.received.Sub(probe.sent)
	if probe.received.IsZero() || rtt >= timeout {
		return 0, context.DeadlineExceeded
	}
	return rtt, nil
}

func (s *Session) canPing() bool {
	select {
	case <-s.Device.done:
		return false
	default:
		return s.ready.Load() && !s.recovering.Load() && s.ctx.Err() == nil
	}
}
