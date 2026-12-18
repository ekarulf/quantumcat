package protocol

import (
	"bytes"
	"errors"
	"io"
	"testing"
	"testing/iotest"
	"time"

	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
)

func TestReadFrame(t *testing.T) {
	for _, kind := range []byte{ClientHello, ServerHello, ClientFinish, ServerAccepted} {
		fromClient := kind == ClientHello || kind == ClientFinish
		want := frame(kind, make([]byte, payloadSize(kind)))
		r := iotest.OneByteReader(bytes.NewReader(bytes.Repeat(want, 2)))
		for range 2 {
			got, err := ReadFrame(r, fromClient)
			if err != nil || !bytes.Equal(got, want) {
				t.Fatalf("split or coalesced frame %d: %v", kind, err)
			}
		}
		for _, bad := range []int{-1, 0, 4, 5, 6, 7} {
			buf := bytes.Clone(want)
			if bad >= 0 {
				buf[bad] ^= 0xff
			}
			r := bytes.NewReader(buf)
			if _, err := ReadFrame(r, fromClient != (bad == -1)); err == nil || r.Len() != len(want)-8 {
				t.Fatalf("kind %d, mutation %d: consumed invalid frame body", kind, bad)
			}
		}
		for _, size := range []int{7, len(want) - 1} {
			if _, err := ReadFrame(bytes.NewReader(want[:size]), fromClient); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("truncated %d at %d: %v", kind, size, err)
			}
		}
	}
}

func TestRenewalBindingAndRemoval(t *testing.T) {
	s, c, hello, src, now := fixture(t)
	ctx := t.Context()
	defer s.Close()
	reply, _ := s.HandleBound(ctx, src, hello, now, Binding{})
	_, finish, err := c.Complete(ctx, reply)
	if err != nil {
		t.Fatal(err)
	}
	firstAck, installed := s.HandleBound(ctx, src, finish, now, Binding{})
	if installed == nil || !c.Accepted(firstAck) {
		t.Fatal("bootstrap failed")
	}
	installed.Installed(true)
	bound := Binding{Active: true, Peer: installed.Peer, Disco: installed.Keys.Disco}
	noReply := func(frame []byte, b Binding) {
		t.Helper()
		if reply, candidate := s.HandleBound(ctx, src, frame, now, b); reply != nil || candidate != nil {
			t.Fatal("unexpected reply or installation")
		}
	}
	noReply(finish, Binding{})

	// Start a legitimate renewal and two signed competitors on the same WG
	// source. Neither a different authorized owner nor a new discovery key
	// may invalidate a competing offer or the last successful receipt.
	other, err := software.Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Destroy()
	pub, _ := other.PublicKey(ctx)
	original := s.Authorized
	s.Authorized = func(yield func(PeerID, []byte) bool) {
		if yield(ID(pub), pub) {
			original(yield)
		}
	}
	var goodFinish, goodHello []byte
	for _, variant := range []string{"valid", "owner", "disco"} {
		keys, signer := installed.Keys, c.identity
		if variant == "owner" {
			signer = other
		} else if variant == "disco" {
			keys.Disco[0] ^= 1
		}
		next, offer, err := NewClient(ctx, signer, software.NewKEM, c.serverPublic, keys, s.Keys, now)
		if err != nil {
			t.Fatal(err)
		}
		response, _ := s.HandleBound(ctx, src, offer, now, bound)
		_, proof, err := next.Complete(ctx, response)
		next.Close()
		if err != nil {
			t.Fatal(err)
		}
		if variant == "valid" {
			goodFinish, goodHello = proof, offer
			continue
		}
		noReply(proof, bound)
		if ack, peer := s.HandleBound(ctx, src, finish, now, bound); peer != nil || !bytes.Equal(ack, firstAck) {
			t.Fatalf("%s mismatch displaced current receipt", variant)
		}
	}
	noReply(goodFinish, Binding{})
	now = now.Add(time.Second)
	if retry, _ := s.HandleBound(ctx, src, goodHello, now, bound); len(retry) == 0 {
		t.Fatal("valid competing offer was erased")
	}
	if len(s.pending) != 4 || len(s.replay) != 4 {
		t.Fatalf("unexpected pending/replay size %d/%d", len(s.pending), len(s.replay))
	}
	var old []*pending
	for _, p := range s.pending {
		old = append(old, p)
	}
	s.InvalidateSource(src)
	for _, p := range old {
		if p.hk != [32]byte{} || p.session.PSK != [32]byte{} {
			t.Fatal("retained secrets after removal")
		}
	}
	// Even readmitting the same WG key, owner and disco cannot revive
	// a pending renewal, its nonce, or an old cached acknowledgement.
	now = now.Add(time.Second)
	for _, frame := range [][]byte{goodFinish, finish, goodHello, hello} {
		noReply(frame, bound)
	}
	if len(s.pending) != 0 || len(s.replay) != 4 {
		t.Fatal("removed source revived or nonce reservation lost")
	}
}
