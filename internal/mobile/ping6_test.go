package mobile

import (
	"bytes"
	"context"
	"testing"
	"testing/synctest"
	"time"

	"tailscale.com/net/packet"
)

type pingResult struct {
	rtt time.Duration
	err error
}

// Intercept the queued request and prepare a reply from the paired server.
func pendingPing(t *testing.T, s *Session) ([]byte, <-chan pingResult) {
	t.Helper()
	result := make(chan pingResult, 1)
	go func() {
		rtt, err := s.Ping6()
		result <- pingResult{rtt, err}
	}()
	select {
	case req := <-s.toWG:
		if !validPacket(req, s.local, s.remote, packet.ICMP6EchoRequest) ||
			transportChecksum(req) != 0xffff || len(req) < 48+16 {
			t.Fatal("invalid ping6 request")
		}
		return echoPacket(s.remote, s.local, packet.ICMP6EchoReply, req[44:]), result
	case got := <-result:
		t.Fatalf("ping resolved without a request: %+v", got)
		return nil, nil
	}
}

func TestPing6MatchesOnlyItsOwnReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Session{Device: testDevice(t), ctx: t.Context()}
		s.ready.Store(true)
		s.system[15] = 3
		reply, result := pendingPing(t, s)
		// The system can concurrently use the same ID and sequence.
		body := bytes.Clone(reply[44:])
		body[4] ^= 1
		if !s.Send(echoPacket(s.system, s.remote, packet.ICMP6EchoRequest, body)) {
			t.Fatal("system ping6 failed during app measurement")
		}
		<-s.toWG
		bad := bytes.Clone(reply)
		bad[42]++
		_, err := s.Write([][]byte{bad, echoPacket(s.remote, s.local, packet.ICMP6EchoReply, body)}, 0)
		check(t, err)
		time.Sleep(25*time.Millisecond + 500*time.Microsecond)
		_, err = s.Write([][]byte{reply, reply}, 0)
		check(t, err)
		if got := <-result; got.err != nil || got.rtt != 25500*time.Microsecond {
			t.Fatalf("wrong app ping result: %+v", got)
		}
		if len(s.toOS) != 1 || !bytes.Equal(<-s.toOS, echoPacket(s.remote, s.system, packet.ICMP6EchoReply, body)) {
			t.Fatal("only the system ping reply should reach the OS")
		}
	})
}

func TestPing6TimeoutAndLateReply(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Session{Device: testDevice(t), ctx: t.Context()}
		s.ready.Store(true)
		start := time.Now()
		late, result := pendingPing(t, s)
		if _, err := s.Ping6(); err != errPingUnavailable {
			t.Fatalf("overlapping ping: %v", err)
		}
		if got := <-result; got.err != context.DeadlineExceeded || time.Since(start) != time.Second {
			t.Fatalf("expected timeout after one second, got %+v after %v", got, time.Since(start))
		}
		reply, result := pendingPing(t, s)
		_, err := s.Write([][]byte{late}, 0)
		check(t, err)
		time.Sleep(time.Millisecond)
		_, err = s.Write([][]byte{reply}, 0)
		check(t, err)
		if got := <-result; got.err != nil || got.rtt != time.Millisecond || len(s.toOS) != 0 {
			t.Fatalf("failed to isolate late reply: %+v", got)
		}
	})
}

func TestPing6UnavailableIsNotLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &Session{Device: testDevice(t), ctx: t.Context()}
		unavailable := func() {
			t.Helper()
			if _, err := s.Ping6(); err != errPingUnavailable {
				t.Fatalf("expected unavailable, got %v", err)
			}
		}
		unavailable() // Before authentication.
		s.ready.Store(true)
		s.recovering.Store(true)
		unavailable()
		s.recovering.Store(false)
		for range cap(s.toWG) {
			s.toWG <- nil
		}
		unavailable()
		for range cap(s.toWG) {
			<-s.toWG
		}
		_, result := pendingPing(t, s)
		start := time.Now()
		check(t, s.Device.Close())
		if got := <-result; got.err != errPingUnavailable || time.Since(start) != 0 {
			t.Fatalf("close should immediately wake the worker: %+v", got)
		}
		unavailable()
	})
}
