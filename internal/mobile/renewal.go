package mobile

import (
	"bytes"
	"context"
	"errors"
	"net"
	"sync"
)

// RenewalOp values match QCat.h. Each call queues work and returns immediately.
// Swift copies writes before returning and reports completion by session and
// stream ID. Neither side retains pointers into the other's memory.
type RenewalOp int32

const (
	RenewalOpen RenewalOp = iota + 1
	RenewalRead
	RenewalWrite
	RenewalClose

	RenewalBuffer = 8192
)

type RenewalQueue func(stream uint64, op RenewalOp, data []byte)

// SetRenewalDialer only enables the protocol's internal renewal socket.
// The OS still owns every TCP tuple, including the renewal connection.
func (s *Session) SetRenewalDialer(queue RenewalQueue) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || s.ctx.Err() != nil || queue == nil {
		return errors.New("invalid renewal dialer or session state")
	}
	s.client.DialRenewal = func(ctx context.Context) (net.Conn, error) {
		return s.dialRenewal(ctx, queue)
	}
	return nil
}

type renewalConn struct {
	net.Conn
	id     uint64
	ready  chan struct{}
	reads  chan []byte
	writes chan struct{}
	done   chan struct{}
	stop   func()
}

func (c *renewalConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

// The pipe gives the protocol ordinary net.Conn deadlines and backpressure.
// Each pump issues at most one native operation at a time. Closing either
// direction interrupts both pumps, even if Swift never answers.
func (s *Session) dialRenewal(ctx context.Context, queue RenewalQueue) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	app, bridge := net.Pipe()
	c := &renewalConn{
		Conn: app, id: s.nextStream.Add(1), ready: make(chan struct{}, 1),
		reads: make(chan []byte, 1), writes: make(chan struct{}, 1), done: make(chan struct{}),
	}
	send := func(op RenewalOp, data []byte) { queue(c.id, op, data) }
	c.stop = sync.OnceFunc(func() {
		s.stream.CompareAndSwap(c, nil)
		close(c.done)
		bridge.Close()
		send(RenewalClose, nil)
	})
	if !s.stream.CompareAndSwap(nil, c) {
		return nil, errors.New("renewal stream already open")
	}
	send(RenewalOpen, nil)
	select {
	case <-ctx.Done():
		c.Close()
		return nil, ctx.Err()
	case <-s.ctx.Done():
		c.Close()
		return nil, s.ctx.Err()
	case <-c.done:
		return nil, net.ErrClosed
	case <-c.ready:
	}
	stop := context.AfterFunc(s.ctx, c.stop)
	go func() {
		defer stop()
		defer c.stop()
		for {
			send(RenewalRead, nil)
			select {
			case <-c.done:
				return
			case data := <-c.reads:
				if _, err := bridge.Write(data); err != nil {
					return
				}
			}
		}
	}()
	go func() {
		defer c.stop()
		buf := make([]byte, RenewalBuffer)
		for {
			n, err := bridge.Read(buf)
			if err != nil {
				return
			}
			send(RenewalWrite, buf[:n])
			select {
			case <-c.done:
				return
			case <-c.writes:
			}
		}
	}()
	return c, nil
}

// RenewalResult runs on a Network.framework queue. Never wait for a Go
// reader there. Late completions from a previous stream are harmless.
func (s *Session) RenewalResult(stream uint64, op RenewalOp, data []byte) {
	c := s.stream.Load()
	if c == nil || c.id != stream {
		return
	}
	switch op {
	case RenewalOpen:
		select {
		case c.ready <- struct{}{}:
		default:
		}
	case RenewalRead:
		if len(data) == 0 || len(data) > RenewalBuffer {
			c.stop()
			return
		}
		select {
		case c.reads <- bytes.Clone(data):
		default:
			c.stop()
		}
	case RenewalWrite:
		select {
		case c.writes <- struct{}{}:
		default:
		}
	default:
		c.stop()
	}
}
