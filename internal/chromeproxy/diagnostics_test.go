package chromeproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"strings"
	"testing"
	"testing/synctest"
)

type diagnosticPeer struct {
	conn net.Conn
	err  error
}

func (p diagnosticPeer) DialTCPPort(context.Context, uint16) (net.Conn, error) {
	return p.conn, p.err
}

func TestDiagnosticStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := Diagnostics{Timeline: new(Timeline)}
		ctx := WithDiagnostics(t.Context(), &d)
		// The first proxy is offline and absent from the candidate slice.
		// A TCP failure on the second and timeout on the third should leave
		// the fourth labeled by configured position, not candidate order.
		client, local := net.Pipe()
		defer client.Close()
		upstream, server := net.Pipe()
		defer server.Close()
		pool := peerPool{slots: []Peer{nil,
			slotPeer{diagnosticPeer{err: errors.New("private 192.0.2.1")}, 2},
			slotPeer{diagnosticPeer{err: context.DeadlineExceeded}, 3},
			slotPeer{diagnosticPeer{conn: upstream}, 4},
		}}
		go forward(ctx, local, pool.candidates())
		synctest.Wait()
		s := d.Snapshot()
		if s.Attempts != 3 || s.Opened != 1 || s.Timeouts != 1 || s.Failed != 1 ||
			s.LastAttempt != 4 || s.LastOpened != 4 || s.Sent != 0 || s.Received != 0 {
			t.Fatalf("dial counters: %+v", s)
		}
		send := func(src, dst net.Conn, message string) {
			t.Helper()
			go func() {
				if _, err := io.WriteString(src, message); err != nil {
					t.Error(err)
				}
			}()
			got := make([]byte, len(message))
			if _, err := io.ReadFull(dst, got); err != nil || string(got) != message {
				t.Fatalf("stream changed: got %q, %v", got, err)
			}
			synctest.Wait()
		}
		const request = "GET http://private.invalid/ HTTP/1.1\r\n"
		const headers = "Host: private.invalid\r\n\r\n"
		send(client, server, request)
		send(client, server, headers)
		if s = d.Snapshot(); s.Sent != 1 || s.Received != 0 || s.LastStatus != 0 {
			t.Fatalf("waiting for reply: %+v", s)
		}
		send(server, client, "HTTP/1.1 40")
		if s = d.Snapshot(); s.Sent != 1 || s.Received != 1 || s.LastStatus != 0 {
			t.Fatalf("fragmented reply: %+v", s)
		}
		send(server, client, "3 Forbidden\r\n\r\n")
		send(server, client, "HTTP/1.1 200 OK\r\n")
		if s = d.Snapshot(); s.Sent != 1 || s.Received != 1 || s.LastStatus != 403 || s.Attempts != 3 {
			t.Fatalf("should report first status only, without retry: %+v", s)
		}
		want := []string{
			"Local proxy accepted",
			"Server 2 connecting to port 4750", "Server 2 connection failed",
			"Server 3 connecting to port 4750", "Server 3 connection timed out",
			"Server 4 connecting to port 4750", "Server 4 connected",
			"First bytes sent to proxy", "First reply bytes delivered", "Proxy HTTP 403",
		}
		// An exact allowlist also rules out the target, headers, response
		// reason, second HTTP status, IP address and raw error above.
		for i, label := range want {
			want[i] = "+0.000s  Stream 1 · " + label
		}
		if got := d.Timeline.String(); got != strings.Join(want, "\n") {
			t.Fatalf("unexpected stream events:\n%s", got)
		}
		const response = "HTTP/1.1 403 Forbidden\r\n\r\nHTTP/1.1 200 OK\r\n"
		if s.ProxyActive != 1 || s.SentBytes != int64(len(request+headers)) || s.ReceivedBytes != int64(len(response)) {
			t.Fatalf("live transfer counters: %+v", s)
		}
		client.Close()
		synctest.Wait()
		if d.Snapshot().ProxyActive != 0 {
			t.Fatal("completed proxy still active")
		}
		first := "+0.000s  Stream 1 · First direction stopped · upload EOF"
		last := fmt.Sprintf("+0.000s  Stream 1 · Closed · upload EOF · download closed · sent %d B · received %d B", len(request+headers), len(response))
		if got := d.Timeline.String(); got != strings.Join(append(want, first, last), "\n") {
			t.Fatalf("unexpected close events:\n%s", got)
		}
	})
}

func TestDiagnosticRouteCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := Diagnostics{Timeline: new(Timeline)}
		ctx, cancel := context.WithCancel(WithDiagnostics(t.Context(), &d))
		defer cancel()
		for i := 1; i <= 2; i++ {
			client, local := net.Pipe()
			defer client.Close()
			upstream, server := net.Pipe()
			defer server.Close()
			go forward(ctx, local, []Peer{diagnosticPeer{conn: upstream}})
			go func() { _, _ = io.WriteString(client, strings.Repeat("x", i)) }()
			if _, err := io.CopyN(io.Discard, server, int64(i)); err != nil {
				t.Fatal(err)
			}
			go func() { _, _ = io.WriteString(server, strings.Repeat("y", 2*i)) }()
			if _, err := io.CopyN(io.Discard, client, int64(2*i)); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		if s := d.Snapshot(); s.ProxyActive != 2 || s.SentBytes != 3 || s.ReceivedBytes != 6 {
			t.Fatalf("overlapping streams: %+v", s)
		}
		cancel()
		synctest.Wait()
		report := d.Timeline.String()
		if d.Snapshot().ProxyActive != 0 || strings.Count(report, "route canceled") != 6 ||
			!strings.Contains(report, "sent 1 B · received 2 B") || !strings.Contains(report, "sent 2 B · received 4 B") {
			t.Fatalf("per-stream cancellation counts:\n%s", report)
		}
	})
}

// Only a prefix reached the destination. A half-close alone cannot wake
// the blocked reverse direction, so a hard error must close both sides.
type diagnosticPartialWrite struct{ net.Conn }

func (diagnosticPartialWrite) Write([]byte) (int, error) {
	return 2, errors.New("private error 192.0.2.1")
}
func (diagnosticPartialWrite) CloseWrite() error { return nil }

func TestDiagnosticPartialWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d := Diagnostics{Timeline: new(Timeline)}
		client, local := net.Pipe()
		defer client.Close()
		upstream, server := net.Pipe()
		defer server.Close()
		go forward(WithDiagnostics(t.Context(), &d), local, []Peer{diagnosticPeer{conn: diagnosticPartialWrite{upstream}}})
		if _, err := io.WriteString(client, "private request"); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		report := d.Timeline.String()
		if s := d.Snapshot(); s.ProxyActive != 0 || s.SentBytes != 2 || s.ReceivedBytes != 0 ||
			strings.Contains(report, "private") || strings.Contains(report, "192.0.2.1") ||
			!strings.Contains(report, "Closed · upload copy failed · download closed · sent 2 B · received 0 B") {
			t.Fatalf("partial upload close:\n%s", report)
		}
	})
}

func TestDiagnosticEndReasons(t *testing.T) {
	home, revoke := context.WithCancel(t.Context())
	revoke()
	if copyEndReason(t.Context(), home, io.EOF) != "home revoked" ||
		copyEndReason(t.Context(), nil, context.DeadlineExceeded) != "timeout" {
		t.Fatal("incorrect stream end reason")
	}
	// The longest possible event must fit the fixed ring entry budget.
	log := new(Timeline)
	log.streams.Store(math.MaxUint64 - 1)
	d := Diagnostics{Timeline: log}
	d.newStream().event(fmt.Sprintf("Closed · download route canceled · upload route canceled · sent %d B · received %d B", int64(math.MaxInt64), int64(math.MaxInt64)))
	if !strings.Contains(log.String(), "Closed ·") {
		t.Fatal("close summary too long")
	}
}

func TestDiagnosticStatus(t *testing.T) {
	for text, want := range map[string]uint16{
		"HTTP/1.0 200 OK": 200, "HTTP/1.1 502\r\n": 502, "HTTP/1.1 503 Unavailable": 503,
		"HTTP/1.1 20a OK": 0, "HTTP/1.1 2000 OK": 0, "HTTP/1.1 600 ": 0,
		"HTTP/1.1 099 ": 0, "other HTTP/1.1 403 ": 0, "HTTP/1.1 2": 0,
	} {
		var status responseStatus
		var got uint16
		for i := range len(text) {
			var more bool
			got, more = status.consume([]byte{text[i]})
			if !more {
				break
			}
		}
		if got != want {
			t.Errorf("%q: got %d, want %d", text, got, want)
		}
	}
}
