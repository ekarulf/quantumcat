package tailcat

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

func TestCloseInterruptsRenewal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		started := make(chan struct{})
		c := &Client{started: true, lb: &locoBackend{}}
		c.Bootstrap = func(ctx context.Context, _ func([]byte) error, _ <-chan []byte) (PresharedKey, error) {
			close(started)
			<-ctx.Done()
			return PresharedKey{}, ctx.Err()
		}
		ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { done <- c.Renew(ctx) }()
		<-started
		c.Close()
		if err := <-done; !errors.Is(err, context.Canceled) || ctx.Err() != nil {
			t.Fatalf("Close did not cancel renewal promptly: %v", err)
		}
	})
}
