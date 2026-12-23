package chromeproxy

import (
	"context"
	"io"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

const setupReply = "HTTP/1.1 200 OK\r\n\r\n"

func checkProxySetup(t *testing.T, browser net.Conn) {
	t.Helper()
	defer browser.Close()
	browser.SetDeadline(time.Now().Add(time.Second))
	if _, err := io.WriteString(browser, checkRequest); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(setupReply))
	if _, err := io.ReadFull(browser, reply); err != nil || string(reply) != setupReply {
		t.Fatalf("unexpected proxy reply %q, %v", reply, err)
	}
}

func TestPoolRefreshAfterDialFailure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &Diagnostics{Timeline: new(Timeline)}
		pool := &peerPool{slots: make([]Peer, 3)}
		listener, stop := serveTestPool(t, pool, d)
		defer stop()
		browser := listener.dial(t)
		synctest.Wait()

		slow := checkPeer(func(ctx context.Context, _ uint16) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		pool.set(0, slotPeer{slow, 1})
		stale := &offlinePeer{}
		pool.set(1, slotPeer{stale, 2})
		synctest.Wait()
		synctest.Sleep(100 * time.Millisecond)

		// The failed slot changes object while it is in flight. Neither
		// its replacement nor a withdrawn fallback should see another dial.
		replacement := &offlinePeer{}
		pool.set(0, slotPeer{replacement, 1})
		pool.set(1, nil)
		pool.set(2, slotPeer{proxyReply(t, setupReply), 3})
		synctest.Sleep(3 * time.Second)
		synctest.Wait()
		if s := d.Snapshot(); s.Waited != 1 || s.Attempts != 2 || s.Timeouts != 1 ||
			s.LastOpened != 3 || replacement.calls.Load() != 0 || stale.calls.Load() != 0 {
			t.Fatalf("failed to refresh the pool: %+v\n%s", s, d.Timeline)
		}
		checkProxySetup(t, browser)
	})
}

func TestUnansweredProxyReleasesCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := &Diagnostics{}
		pool := &peerPool{slots: make([]Peer, 2)}
		listener, stop := serveTestPool(t, pool, d)
		defer stop()
		pool.set(0, slotPeer{checkPeer(func(context.Context, uint16) (net.Conn, error) {
			a, b := net.Pipe()
			go func() { defer b.Close(); io.Copy(io.Discard, b) }()
			return a, nil
		}), 1})
		for range 64 {
			browser := listener.dial(t)
			if _, err := io.WriteString(browser, checkRequest); err != nil {
				t.Fatal(err)
			}
		}
		synctest.Wait()
		if s := d.Snapshot(); s.ProxyActive != 64 || s.Sent != 64 || s.Received != 0 {
			t.Fatalf("expected all workers waiting for replies: %+v", s)
		}
		// The healthy peer should receive only the new request. Even
		// silent upstreams may already have acted on the earlier ones.
		pool.set(0, nil)
		pool.set(1, slotPeer{proxyReply(t, setupReply), 2})
		synctest.Sleep(proxyReplyTimeout + time.Millisecond)
		synctest.Wait()
		if s := d.Snapshot(); s.ProxyActive != 0 || s.Attempts != 64 {
			t.Fatalf("stalled connections retained or replayed: %+v", s)
		}
		checkProxySetup(t, listener.dial(t))
		if s := d.Snapshot(); s.Busy != 0 || s.LastOpened != 2 {
			t.Fatalf("new connection refused: %+v", s)
		}
	})
}

func TestProxyReplyDeadline(t *testing.T) {
	for _, withDiagnostics := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			ctx := t.Context()
			d := &Diagnostics{Timeline: new(Timeline)}
			if withDiagnostics {
				ctx = WithDiagnostics(ctx, d)
			}
			open := func() (net.Conn, net.Conn) {
				browser, client := net.Pipe()
				proxy, server := net.Pipe()
				t.Cleanup(func() { browser.Close(); server.Close() })
				go forward(ctx, client, []Peer{diagnosticPeer{conn: proxy}})
				return browser, server
			}
			send := func(from, to net.Conn, data string) {
				t.Helper()
				go func() {
					if _, err := io.WriteString(from, data); err != nil {
						t.Error(err)
					}
				}()
				buf := make([]byte, len(data))
				if _, err := io.ReadFull(to, buf); err != nil || string(buf) != data {
					t.Fatalf("stream interrupted: %q %v", buf, err)
				}
				synctest.Wait()
			}
			idle, _ := open()
			partial, stalled := open()
			active, healthy := open()
			send(partial, stalled, checkRequest)
			send(stalled, partial, "HTTP/1.1 200 OK\r\n")
			send(active, healthy, checkRequest)
			send(healthy, active, "HTTP/1.1 200 OK\r\n\r")
			send(healthy, active, "\n")
			synctest.Sleep(24 * time.Hour)
			synctest.Wait()
			expectEOF(t, idle)
			expectEOF(t, partial)
			send(active, healthy, "opaque payload")
			send(healthy, active, "still open")
			if withDiagnostics && (d.Snapshot().ProxyActive != 1 || strings.Count(d.Timeline.String(), "Proxy reply timed out") != 2) {
				t.Fatalf("unexpected reply timeouts:\n%s", d.Timeline)
			}
		})
	}
}
