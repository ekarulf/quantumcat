package protocol

import (
	"context"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
)

func TestRejectedPacketsDoNotSweepTables(t *testing.T) {
	s, _, _, src, now := fixture(t)
	s.pending = map[[hashSize]byte]*pending{{1}: {expires: now.Add(-time.Second)}}
	s.replay = map[[hashSize]byte]time.Time{{1}: now.Add(-time.Second)}
	s.limits = map[[32]byte]bucket{{1}: {start: now.Add(-time.Hour)}}
	for _, kind := range []byte{ClientFinish, ServerAccepted} {
		for n := 0; n < 100; n++ {
			s.Handle(context.Background(), src, frame(kind, make([]byte, hashSize+proofSize)), now)
		}
	}
	if len(s.pending) != 1 || len(s.replay) != 1 || len(s.limits) != 1 {
		t.Fatal("rejected packet swept shared state")
	}
	s.Expire(now)
	if len(s.pending)+len(s.replay)+len(s.limits) != 0 {
		t.Fatal("periodic expiry failed")
	}
}

func TestRotatingSourcesCannotBypassResolutionBudget(t *testing.T) {
	s, _, hello, _, now := fixture(t)
	visited := 0
	s.Authorized = func(yield func(PeerID, []byte) bool) { visited++; yield(PeerID{1}, nil) }
	for n := 0; n < 256; n++ {
		src := [32]byte{byte(n), 1}
		packet := append([]byte(nil), hello...)
		copy(packet[8+32:8+64], src[:])
		s.Handle(context.Background(), src, packet, now)
	}
	if visited != 128 {
		t.Fatalf("resolution scans=%d want 128", visited)
	}
	if len(s.limits) != 128 {
		t.Fatalf("allocated source records=%d", len(s.limits))
	}
}

func TestInvalidFinishDoesNotEnumerateAuthority(t *testing.T) {
	s, c, hello, src, now := fixture(t)
	reply, _ := s.Handle(context.Background(), src, hello, now)
	_, finish, err := c.Complete(context.Background(), reply)
	if err != nil {
		t.Fatal(err)
	}
	finish[len(finish)-1] ^= 1
	s.Authorized = func(func(PeerID, []byte) bool) { t.Fatal("unauthenticated finish enumerated peers") }
	s.Handle(context.Background(), src, finish, now)
}

func TestSourceAtLimitLeavesResolutionCreditForRenewal(t *testing.T) {
	s, client, hello, src, now := fixture(t)
	ctx := t.Context()
	reply, _ := s.Handle(ctx, src, hello, now)
	_, finish, err := client.Complete(ctx, reply)
	if err != nil {
		t.Fatal(err)
	}
	ack, session := s.Handle(ctx, src, finish, now)
	if session == nil || !client.Accepted(ack) {
		t.Fatal("initial handshake failed")
	}
	session.Installed(true)

	at := now.Add(time.Second)
	otherKeys := session.Keys
	otherKeys.WG[0] ^= 1
	other, otherHello, err := NewClient(ctx, client.identity, software.NewKEM, client.serverPublic, otherKeys, s.Keys, at)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	s.limits[otherKeys.WG] = bucket{start: at, tokens: 0}
	s.resolution = bucket{start: at, tokens: 1}
	if reply, _ := s.Handle(ctx, otherKeys.WG, otherHello, at); reply != nil {
		t.Fatal("source over its limit was admitted")
	}

	renewal, hello, err := NewClient(ctx, client.identity, software.NewKEM, client.serverPublic, session.Keys, s.Keys, at)
	if err != nil {
		t.Fatal(err)
	}
	defer renewal.Close()
	reply, _ = s.Handle(ctx, src, hello, at)
	psk, finish, err := renewal.Complete(ctx, reply)
	if err != nil {
		t.Fatalf("renewal with one remaining resolution credit: %v", err)
	}
	ack, renewed := s.Handle(ctx, src, finish, at)
	if renewed == nil || renewed.PSK != psk || psk == session.PSK || !renewal.Accepted(ack) {
		t.Fatal("renewal did not install the fresh PSK with the resolution bucket exhausted")
	}
	renewed.Installed(true)
	s.Authorized = nil
	if ack, _ := s.Handle(ctx, src, finish, at); ack != nil {
		t.Fatal("revoked peer received a cached acknowledgement")
	}
}
