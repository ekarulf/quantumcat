package chromeproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// Exercise the real accept loop, including its worker cap and shutdown,
// without touching a system interface or running a live qcat server.
type streamListener chan net.Conn

func (l streamListener) Accept() (net.Conn, error) {
	c, ok := <-l
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}
func (l streamListener) Addr() net.Addr { return nil }
func (l streamListener) Close() error   { close(l); return nil }

func (l streamListener) dial(t *testing.T) net.Conn {
	browser, local := net.Pipe()
	t.Cleanup(func() { browser.Close() })
	l <- local
	return browser
}

func serveTestPool(t *testing.T, pool *peerPool, d *Diagnostics) (streamListener, func()) {
	l := make(streamListener)
	f := Frontend{listener: l}
	ctx, cancel := context.WithCancel(WithDiagnostics(t.Context(), d))
	done := make(chan error, 1)
	go func() { done <- f.servePool(ctx, pool) }()
	stop := func() {
		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("unexpected stop: %v", err)
			}
		default:
			t.Error("accept loop did not release all workers on cancellation")
		}
	}
	return l, stop
}

func TestAcceptDuringPeerAuthentication(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &Diagnostics{Timeline: new(Timeline)}
		pool := &peerPool{slots: make([]Peer, 2)}
		listener, stop := serveTestPool(t, pool, d)
		defer stop()
		browser := listener.dial(t)
		write := make(chan error, 1)
		go func() {
			_, err := io.WriteString(browser, checkRequest)
			write <- err
		}()
		synctest.Sleep(800 * time.Millisecond)
		synctest.Wait()
		select {
		case err := <-write:
			t.Fatalf("first stream was closed or consumed before authentication: %v\n%s", err, d.Timeline)
		default:
		}

		const reply = "HTTP/1.1 200 OK\r\n\r\n"
		pool.set(1, slotPeer{proxyReply(t, reply), 2})
		synctest.Wait()
		if err := <-write; err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(reply))
		if _, err := io.ReadFull(browser, got); err != nil || string(got) != reply {
			t.Fatalf("first stream did not receive the original reply: %q, %v", got, err)
		}
		browser.Close()
		synctest.Wait()
		s := d.Snapshot()
		if s.Accepted != 1 || s.Waited != 1 || s.Resumed != 1 || s.NoPeer != 0 ||
			s.Attempts != 1 || s.LastOpened != 2 || s.LastStatus != 200 {
			t.Fatalf("early stream: %+v\n%s", s, d.Timeline)
		}
		if !strings.Contains(d.Timeline.String(), "+0.800s  Stream 1 · Eligible route ready") {
			t.Fatalf("missing wake-up event:\n%s", d.Timeline)
		}
	})
}

func TestRouteWaitDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &Diagnostics{Timeline: new(Timeline)}
		pool := &peerPool{slots: make([]Peer, 1)}
		listener, stop := serveTestPool(t, pool, d)
		defer stop()
		first := listener.dial(t)
		synctest.Sleep(4 * time.Second)
		second := listener.dial(t)
		synctest.Wait()
		// Simulate a peer that disappeared before any waiter could reacquire
		// the lock. Both streams must resubscribe with their own old deadline.
		pool.mu.Lock()
		close(pool.available)
		pool.available = nil
		pool.mu.Unlock()
		synctest.Sleep(time.Second - time.Millisecond)
		if s := d.Snapshot(); s.Waited != 2 || s.NoPeer != 0 || s.Attempts != 0 {
			t.Fatalf("unexpected activity before deadline: %+v", s)
		}
		synctest.Sleep(time.Millisecond)
		synctest.Wait()
		if s := d.Snapshot(); s.NoPeer != 1 || s.Resumed != 0 || s.Attempts != 0 {
			t.Fatalf("expected first timeout at 5s: %+v", s)
		}
		expectEOF(t, first)
		pool.set(0, &offlinePeer{})
		synctest.Wait()
		expectEOF(t, second)
		if s := d.Snapshot(); s.NoPeer != 1 || s.Resumed != 1 || s.Attempts != 1 {
			t.Fatalf("late publication revived an expired stream: %+v", s)
		}
		if !strings.Contains(d.Timeline.String(), "+5.000s  Stream 1 · Route wait timed out") {
			t.Fatalf("missing timeout event:\n%s", d.Timeline)
		}
	})
}

func TestRouteWaitCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &Diagnostics{Timeline: new(Timeline)}
		pool := &peerPool{slots: make([]Peer, 1)}
		listener, stop := serveTestPool(t, pool, d)
		browser := listener.dial(t)
		synctest.Wait()
		stop()
		expectEOF(t, browser)
		pool.set(0, &offlinePeer{})
		synctest.Wait()
		if s := d.Snapshot(); s.Waited != 1 || s.Resumed != 0 || s.Attempts != 0 || s.NoPeer != 0 {
			t.Fatalf("waiting stream survived cancellation or counted a timeout: %+v", s)
		}
		if !strings.Contains(d.Timeline.String(), "+0.000s  Stream 1 · Route wait canceled") {
			t.Fatalf("cancellation did not interrupt the wait:\n%s", d.Timeline)
		}
	})
}

func TestRouteWaitCapacityAndRecovery(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &Diagnostics{}
		pool := &peerPool{slots: make([]Peer, 1)}
		listener, stop := serveTestPool(t, pool, d)
		defer stop()
		peer := &offlinePeer{}
		// Every publication must release the entire group. A failed dial
		// does not requeue the stream. The 65th admission is rejected.
		for round := int64(1); round <= 2; round++ {
			pool.set(0, nil)
			for range 64 {
				listener.dial(t)
			}
			excess := listener.dial(t)
			synctest.Wait()
			if s := d.Snapshot(); s.Waited != round*64 || s.Busy != round || s.NoPeer != 0 {
				t.Fatalf("worker limit not enforced: %+v", s)
			}
			expectEOF(t, excess)
			pool.set(0, peer)
			synctest.Wait()
			if s := d.Snapshot(); s.Resumed != round*64 || s.Attempts != round*64 || s.NoPeer != 0 {
				t.Fatalf("waiters left behind: %+v", s)
			}
		}
		// A connection arriving with a ready peer must never wait.
		ready := listener.dial(t)
		synctest.Wait()
		expectEOF(t, ready)
		if s := d.Snapshot(); s.Waited != 128 || s.Resumed != 128 || s.Attempts != 129 {
			t.Fatalf("ready path delayed: %+v", s)
		}
	})
}

func expectEOF(t *testing.T, c net.Conn) {
	t.Helper()
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Fatalf("expected a closed stream: %v", err)
	}
}
