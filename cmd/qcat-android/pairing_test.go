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
	for _, outcome := range []string{
		"client first", "server first", "declined", "cancelled", "invalid",
		"declined after client", "cancelled after client", "cancelled after server", "unconfirmed result",
	} {
		t.Run(outcome, func(t *testing.T) {
			p := newPairing()
			defer p.cancel()
			deadline := time.AfterFunc(3*time.Second, p.cancel)
			defer deadline.Stop()
			shown := make(chan struct{})
			operator := make(chan bool, 1)
			serverConfirmed := make(chan struct{})
			clientConfirmed := make(chan struct{})
			finished := make(chan struct{})
			join := func(ctx context.Context, link string, id provider.Identity, name string, show func(string), confirm <-chan struct{}) (mobile.Peer, error) {
				defer close(finished)
				got, err := id.PublicKey(ctx)
				if err != nil || !bytes.Equal(got, public) || link != "invitation" || name != "Chromebook" {
					t.Error("unexpected device or invitation")
				}
				if outcome == "invalid" {
					return mobile.Peer{}, errors.New("invalid invitation")
				}
				show("001 234")
				close(shown)
				result := mobile.Peer{Descriptor: []byte("approved descriptor")}
				if outcome == "unconfirmed result" {
					return result, nil
				}
				server := operator
				for confirm != nil || server != nil {
					select {
					case _, ok := <-confirm:
						if !ok {
							t.Error("client closed the confirmation channel")
							return mobile.Peer{}, context.Canceled
						}
						close(clientConfirmed)
						confirm = nil
					case approved := <-server:
						if !approved {
							return result, errors.New("declined")
						}
						close(serverConfirmed)
						server = nil
					case <-ctx.Done():
						return result, nil // a late approval must still be ignored
					}
				}
				return result, nil
			}
			seed := identity.Bytes()
			if p.confirmCode() {
				t.Fatal("confirmed before starting")
			}
			if !p.start(seed, "invitation", join) || p.start(seed, "invitation", join) {
				t.Fatal("expected one start per handle")
			}
			clear(seed)
			wantCode := "001 234"
			if outcome == "invalid" {
				wantCode = ""
			} else {
				select {
				case <-shown:
				case <-p.ctx.Done():
					t.Fatal("did not receive verification code")
				}
			}
			if p.confirmCode() || len(p.confirm) != 0 {
				t.Fatal("confirmed before delivering the code")
			}
			if code := p.wait(p.code); code != wantCode {
				t.Fatal("unexpected code")
			}
			if len(p.confirm) != 0 || len(p.server) != 0 {
				t.Fatal("displaying a code must not confirm or approve the request")
			}
			select {
			case <-clientConfirmed:
				t.Fatal("delivered a confirmation without user action")
			default:
			}
			wait := func(sent <-chan struct{}) {
				t.Helper()
				select {
				case <-sent:
				case <-p.ctx.Done():
					t.Fatal("confirmation was not delivered")
				}
			}
			client := func() {
				t.Helper()
				if !p.confirmCode() || p.confirmCode() {
					t.Fatal("expected one client confirmation")
				}
				wait(clientConfirmed)
			}
			want := ""
			switch outcome {
			case "client first":
				client()
				operator <- true
				want = "approved descriptor"
			case "server first":
				operator <- true
				wait(serverConfirmed)
				client()
				want = "approved descriptor"
			case "declined":
				operator <- false
			case "declined after client":
				client()
				operator <- false
			case "cancelled after client":
				client()
				p.cancel()
			case "cancelled after server":
				operator <- true
				wait(serverConfirmed)
				p.cancel()
			case "cancelled":
				p.cancel()
			}
			if got := p.wait(p.server); got != want {
				t.Fatal("unexpected pairing result")
			}
			<-finished
			if p.confirmCode() {
				t.Fatal("confirmed a finished or cancelled pairing")
			}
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
