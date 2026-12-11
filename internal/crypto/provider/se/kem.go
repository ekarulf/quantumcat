package se

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/ekarulf/quantumcat/internal/crypto/provider"
)

// Each handshake has exclusive use of a helper until Destroy. Keep one idle
// process for the next renewal; concurrent handshakes get independent workers.
func (i *Identity) NewKEM(ctx context.Context) (provider.KEM, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return nil, errors.New("Enclave identity closed")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	h := i.idleKEM
	i.idleKEM = nil
	if h != nil {
		select {
		case <-h.Done():
			h.Close()
			h = nil
		default:
		}
	}
	if h == nil {
		var err error
		h, err = i.open(ctx)
		if err != nil {
			return nil, err
		}
	}
	if _, err := h.call(ctx, 5, nil); err != nil {
		h.Close()
		return nil, err
	}
	return &ephemeral{owner: i, helper: h}, nil
}

type ephemeral struct {
	mu     sync.Mutex
	owner  *Identity
	helper *Helper
}

func (k *ephemeral) call(ctx context.Context, op byte, payload []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.helper == nil {
		return nil, errors.New("Enclave KEM destroyed")
	}
	reply, err := k.helper.call(ctx, op, payload)
	if err != nil {
		// A failed call may leave a partially read response or a live key.
		k.helper.Close()
		k.helper = nil
	}
	return reply, err
}

func (k *ephemeral) PublicKey(ctx context.Context) ([]byte, error) { return k.call(ctx, 6, nil) }
func (k *ephemeral) Decapsulate(ctx context.Context, ct []byte) ([]byte, error) {
	return k.call(ctx, 7, ct)
}

func (k *ephemeral) Destroy() {
	k.mu.Lock()
	h := k.helper
	k.helper = nil
	k.mu.Unlock()
	if h == nil {
		return
	}
	i := k.owner
	i.mu.Lock()
	defer i.mu.Unlock()
	if !i.closed && i.idleKEM == nil {
		// A handshake can end before decapsulation. Confirm the helper has
		// erased its key before returning it to the identity.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_, err := h.call(ctx, 8, nil)
		cancel()
		if err == nil {
			i.idleKEM = h
			return
		}
	}
	h.Close()
}
