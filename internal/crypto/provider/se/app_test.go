package se

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestAppServerDataRecovery(t *testing.T) {
	for _, tc := range []struct {
		name, first, next, wantErr string
		wantOpens                  int
	}{
		{"after sign timeout", "stall", "ok", "", 2},
		{"dead before read", "dead", "ok", "", 2},
		{"died during read", "dropped", "ok", "", 2},
		{"identity replaced", "dropped", "wrong-key", "public key changed", 2},
		{"retry limit", "dropped", "dropped", errHelperIPC.Error(), 2},
		{"revoked", "refused", "ok", "Secure Enclave: no", 1},
		{"invalid frame", "invalid", "ok", "invalid helper response size", 1},
		{"read deadline", "slow", "ok", context.DeadlineExceeded.Error(), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			opens := 0
			id, err := openIdentity(ctx, nil, func(context.Context) (*Helper, error) {
				mode := tc.first
				if opens > 0 {
					mode = tc.next
				}
				opens++
				return startReloadHelper(mode, "")
			})
			if err != nil {
				t.Fatal(err)
			}
			app := &AppIdentity{id}
			defer app.Close()
			switch tc.first {
			case "stall":
				short, stop := context.WithTimeout(ctx, 50*time.Millisecond)
				_, err = app.Sign(short, "label", nil)
				stop()
				if err == nil || app.helper != nil {
					t.Fatal("timed out signer was not discarded")
				}
			case "dead":
				app.helper.Close()
			case "slow":
				short, stop := context.WithTimeout(ctx, 50*time.Millisecond)
				defer stop()
				ctx = short
			}
			data, err := app.ServerData(ctx, "Lab")
			if tc.wantErr == "" {
				if err != nil || string(data) != "Lab" {
					t.Fatalf("server lookup = %q, %v", data, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) || app.helper != nil {
				t.Fatalf("expected %q and discarded helper, got %q, %v", tc.wantErr, data, err)
			}
			app.Close()
			if _, err := app.ServerData(t.Context(), "Lab"); err == nil || opens != tc.wantOpens {
				t.Fatalf("closed lookup = %v, opens = %d, want %d", err, opens, tc.wantOpens)
			}
		})
	}
}

func TestAppLookupBudgetStartsAfterHandshake(t *testing.T) {
	var released, deadline time.Time
	app := &AppIdentity{&Identity{open: func(ctx context.Context) (*Helper, error) {
		deadline, _ = ctx.Deadline()
		return nil, errors.New("stop before launching helper")
	}}}
	// Simulate a concurrent signing operation holding the identity lock.
	app.mu.Lock()
	time.AfterFunc(20*time.Millisecond, func() {
		released = time.Now()
		app.mu.Unlock()
	})
	app.ServerData(t.Context(), "Lab")
	if deadline.Before(released.Add(5*time.Second)) || deadline.After(time.Now().Add(5*time.Second)) {
		t.Fatalf("lookup had %v left after waiting for signer", deadline.Sub(released))
	}
}
