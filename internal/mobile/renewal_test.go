package mobile

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
)

func renewalSession(t *testing.T) *Session {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	s := &Session{Device: testDevice(t), client: &tailcat.Client{}, ctx: ctx, cancel: cancel}
	t.Cleanup(s.Close)
	return s
}

func waitRenewal[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(2 * time.Second):
		t.Fatal("renewal bridge stalled")
		panic("unreachable")
	}
}

func TestRenewalDialCancellationAndLateResults(t *testing.T) {
	s := renewalSession(t)
	open, read, closed := make(chan uint64, 2), make(chan uint64, 2), make(chan uint64, 2)
	check(t, s.SetRenewalDialer(func(id uint64, op RenewalOp, _ []byte) {
		switch op {
		case RenewalOpen:
			open <- id
		case RenewalRead:
			read <- id
		case RenewalClose:
			closed <- id
		}
	}))
	dial := func(ctx context.Context) (chan net.Conn, chan error) {
		conn, result := make(chan net.Conn, 1), make(chan error, 1)
		go func() {
			c, err := s.client.DialRenewal(ctx)
			conn <- c
			result <- err
		}()
		return conn, result
	}
	ctx, cancel := context.WithCancel(t.Context())
	_, first := dial(ctx)
	old := waitRenewal(t, open)
	cancel()
	if !errors.Is(waitRenewal(t, first), context.Canceled) || waitRenewal(t, closed) != old {
		t.Fatal("dial cancellation did not retire the stream")
	}
	conns, second := dial(t.Context())
	id := waitRenewal(t, open)
	s.RenewalResult(old, RenewalOpen, nil)
	s.RenewalResult(old, RenewalRead, []byte("stale"))
	s.RenewalResult(old, RenewalClose, nil)
	s.RenewalResult(id, RenewalOpen, nil)
	check(t, waitRenewal(t, second))
	c := waitRenewal(t, conns)
	defer c.Close()
	check(t, c.SetReadDeadline(time.Now()))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read deadline: %v", err)
	}
	check(t, c.SetReadDeadline(time.Now().Add(2*time.Second)))
	go func() {
		for _, part := range []string{"on", "e", "two"} {
			select {
			case request := <-read:
				p := []byte(part)
				s.RenewalResult(request, RenewalRead, p)
				clear(p)
			case <-s.ctx.Done():
				return
			}
		}
	}()
	buf := make([]byte, 6)
	_, err := io.ReadFull(c, buf)
	check(t, err)
	if string(buf) != "onetwo" {
		t.Fatalf("unexpected native response %q", buf)
	}
	check(t, c.Close())
	if waitRenewal(t, closed) != id {
		t.Fatal("closed the wrong native stream")
	}
}

func TestRenewalCloseInterruptsNativeIO(t *testing.T) {
	for _, how := range []string{"session", "connection", "native", "deadline"} {
		t.Run(how, func(t *testing.T) {
			s := renewalSession(t)
			reads, writes, closed := make(chan uint64, 1), make(chan uint64, 1), make(chan uint64, 1)
			check(t, s.SetRenewalDialer(func(id uint64, op RenewalOp, _ []byte) {
				switch op {
				case RenewalOpen:
					s.RenewalResult(id, op, nil)
				case RenewalWrite:
					writes <- id // Neither read nor write ever completes.
				case RenewalRead:
					reads <- id
				case RenewalClose:
					closed <- id
				}
			}))
			c, err := s.client.DialRenewal(t.Context())
			check(t, err)
			defer c.Close()
			done := make(chan error, 2)
			go func() { _, err := c.Read(make([]byte, 1)); done <- err }()
			go func() { _, err := c.Write(bytes.Repeat([]byte{7}, 2*RenewalBuffer)); done <- err }()
			id := waitRenewal(t, reads)
			if waitRenewal(t, writes) != id {
				t.Fatal("mismatched stream IDs")
			}
			switch how {
			case "session":
				s.Close()
			case "connection":
				c.Close()
			case "native":
				s.RenewalResult(id, RenewalClose, nil)
			case "deadline":
				check(t, c.SetDeadline(time.Now()))
			}
			for range 2 {
				err := waitRenewal(t, done)
				if how == "deadline" && !errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatalf("I/O deadline: %v", err)
				}
				if err == nil {
					t.Fatal("I/O completed after close")
				}
			}
			c.Close()
			if waitRenewal(t, closed) != id {
				t.Fatal("native cancellation missing")
			}
		})
	}
}
