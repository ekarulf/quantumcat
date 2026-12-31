//go:build android || darwin || linux

package main

import (
	"context"
	"sync/atomic"

	"github.com/ekarulf/quantumcat/internal/crypto/provider"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/discovery"
	"github.com/ekarulf/quantumcat/internal/mobile"
)

// Keep Java references and the unwrapped seed out of the network wait. The
// background Java worker reads the code and then the approved descriptor.
// Either read can be interrupted by dismissing the dialog on the UI thread.
type pairing struct {
	ctx     context.Context
	cancel  context.CancelFunc
	started atomic.Bool
	code    chan string
	server  chan string
}

func newPairing() *pairing {
	ctx, cancel := context.WithTimeout(context.Background(), discovery.PairWindow)
	return &pairing{ctx: ctx, cancel: cancel, code: make(chan string, 1), server: make(chan string, 1)}
}

type joinFunc func(context.Context, string, provider.Identity, string, func(string)) (mobile.Peer, error)

func (p *pairing) start(seed []byte, link string, join joinFunc) bool {
	if p.ctx.Err() != nil || !p.started.CompareAndSwap(false, true) {
		return false
	}
	identity, err := software.Load(seed)
	if err != nil {
		p.cancel()
		return false
	}
	go func() {
		defer identity.Destroy()
		defer close(p.code)
		defer close(p.server)
		peer, err := join(p.ctx, link, identity, "Chromebook", func(code string) {
			select {
			case p.code <- code:
			case <-p.ctx.Done():
			}
		})
		if err == nil && p.ctx.Err() == nil {
			p.server <- string(peer.Descriptor)
		}
	}()
	return true
}

func (p *pairing) wait(result <-chan string) string {
	if !p.started.Load() {
		return ""
	}
	select {
	case text := <-result:
		if p.ctx.Err() == nil {
			return text
		}
	case <-p.ctx.Done():
	}
	return ""
}
