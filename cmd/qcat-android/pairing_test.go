//go:build android || darwin || linux

package main

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/crypto/provider"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/mobile"
)

func TestPairingResult(t *testing.T) {
	identity, err := software.Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer identity.Destroy()
	public, err := identity.PublicKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, outcome := range []string{"approved", "declined", "cancelled", "invalid"} {
		t.Run(outcome, func(t *testing.T) {
			p := newPairing()
			defer p.cancel()
			deadline := time.AfterFunc(3*time.Second, p.cancel)
			defer deadline.Stop()
			proceed := make(chan struct{})
			finished := make(chan struct{})
			join := func(ctx context.Context, link string, id provider.Identity, name string, show func(string)) (mobile.Peer, error) {
				defer close(finished)
				select {
				case <-proceed:
				case <-ctx.Done():
					return mobile.Peer{}, ctx.Err()
				}
				got, err := id.PublicKey(ctx)
				if err != nil || !bytes.Equal(got, public) || link != "invitation" || name != "Chromebook" {
					t.Error("unexpected device or invitation")
				}
				if outcome == "invalid" {
					return mobile.Peer{}, errors.New("invalid invitation")
				}
				show("001 234")
				result := mobile.Peer{Descriptor: []byte("approved descriptor")}
				switch outcome {
				case "cancelled":
					<-ctx.Done()
					return result, nil // a late approval must still be ignored
				case "declined":
					return result, errors.New("declined")
				default:
					return result, nil
				}
			}
			seed := identity.Bytes()
			if !p.start(seed, "invitation", join) || p.start(seed, "invitation", join) {
				t.Fatal("expected one start per handle")
			}
			clear(seed)
			close(proceed)
			wantCode := "001 234"
			if outcome == "invalid" {
				wantCode = ""
			}
			if code := p.wait(p.code); code != wantCode {
				t.Fatal("unexpected code")
			}
			if outcome == "cancelled" {
				p.cancel()
			}
			want := ""
			if outcome == "approved" {
				want = "approved descriptor"
			}
			if got := p.wait(p.server); got != want {
				t.Fatal("unexpected pairing result")
			}
			<-finished
		})
	}
}

func TestPairingRejectsCancelledOrUnverifiedInput(t *testing.T) {
	p := newPairing()
	defer p.cancel()
	if p.start(nil, "invalid", mobile.JoinPairing) {
		t.Fatal("accepted invalid seed")
	}
	p = newPairing()
	p.cancel()
	if p.start(nil, "invalid", mobile.JoinPairing) || p.wait(p.code) != "" {
		t.Fatal("accepted a cancelled request")
	}
}
