package transport

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/proxy"
	"github.com/tailscale/tailcat"
)

const handshakeTimeout = 25 * time.Second

// Pass the second transport through the application's Bootstrap wrapper. That
// wrapper must still check trust before each send, including a change of path.
type renewalKey struct{}

func renewClient(ctx context.Context, c *tailcat.Client, direct bool, relay func([]byte) error, recv <-chan []byte) (tailcat.PresharedKey, error) {
	dial := c.DialRenewal
	if dial == nil {
		if c.PacketDevice != nil {
			return c.Bootstrap(ctx, relay, recv)
		}
		dial = func(ctx context.Context) (net.Conn, error) { return c.DialTCPPort(ctx, 1) }
	}
	ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	r := &renewal{ctx: ctx, dial: dial, relay: relay, direct: direct, events: make(chan streamEvent)}
	defer func() {
		cancel()
		r.workers.Wait()
	}()
	return c.Bootstrap(context.WithValue(ctx, renewalKey{}, r), r.send, recv)
}

// One exchange owns all the mutable routing state. The stream goroutines
// handle only I/O and never keep or independently retransmit handshake state.
type renewal struct {
	ctx     context.Context
	dial    func(context.Context) (net.Conn, error)
	relay   func([]byte) error
	direct  bool
	events  chan streamEvent
	workers sync.WaitGroup

	started   bool
	opening   bool
	out       chan []byte
	viaStream bool
}

// A new writer, a server frame, or (when both are nil) a lost stream.
type streamEvent struct {
	out   chan []byte
	frame []byte
}

func (r *renewal) send(frame []byte) error {
	if err := r.ctx.Err(); err != nil {
		return err
	}
	first := !r.started
	if first {
		r.started = true
		if r.direct {
			// Wait for SOCKS success, failure or the first retry tick.
			r.open()
			return nil
		}
	}
	if r.viaStream {
		select {
		case r.out <- frame:
			return nil
		default: // A blocked writer must not stall DERP.
		}
	}
	// Magicsock enqueues or drops packets. A relay error is a lost packet,
	// not a reason to abandon this exchange or throw away a working stream.
	// After the first failure only the ticker starts replacement dials.
	// Refusal on both transports cannot turn into a tight loop.
	if err := r.relay(frame); err != nil && first {
		r.open()
	}
	return nil
}

func (r *renewal) sendStream(send func([]byte) error, frame []byte) error {
	r.viaStream = true
	defer func() { r.viaStream = false }()
	return send(frame)
}

func (r *renewal) open() {
	if r.opening || r.out != nil || r.ctx.Err() != nil {
		return
	}
	r.opening = true
	r.workers.Go(func() {
		r.stream()
		r.deliver(streamEvent{})
	})
}

func (r *renewal) deliver(e streamEvent) bool {
	select {
	case r.events <- e:
		return true
	case <-r.ctx.Done():
		return false
	}
}

func (r *renewal) stream() {
	setup, cancel := context.WithTimeout(r.ctx, 3*time.Second)
	defer cancel()
	conn, err := r.dial(setup)
	if err != nil {
		return
	}
	defer conn.Close()
	// Interrupt a blocked SOCKS read/write as well as post-CONNECT I/O.
	stop := context.AfterFunc(r.ctx, func() { conn.Close() })
	defer stop()
	if _, err := proxy.Dial(setup, conn, proxy.RenewalTarget); err != nil {
		return
	}
	cancel()
	deadline, _ := r.ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return
	}
	out := make(chan []byte, 1)
	if !r.deliver(streamEvent{out: out}) {
		return
	}

	// Closing either half interrupts the other. Use independent reads and
	// writes so a lost application-level reply cannot prevent a retry.
	done := make(chan struct{})
	defer close(done)
	r.workers.Go(func() {
		for {
			select {
			case <-done:
				return
			case frame := <-out:
				if err := conn.SetWriteDeadline(minDeadline(deadline, time.Now().Add(3*time.Second))); err != nil {
					conn.Close()
					return
				}
				if n, err := conn.Write(frame); err != nil || n != len(frame) {
					conn.Close()
					return
				}
			}
		}
	})
	for {
		// A half-open connection may keep accepting retransmissions even
		// after its return path has failed. Bound each complete frame so
		// we can redial with the same proof while DERP is unavailable.
		if err := conn.SetReadDeadline(minDeadline(deadline, time.Now().Add(5*time.Second))); err != nil {
			return
		}
		frame, err := protocol.ReadFrame(conn, false)
		if err != nil || !r.deliver(streamEvent{frame: frame}) {
			return
		}
	}
}

func minDeadline(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
