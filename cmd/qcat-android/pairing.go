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

const (
	pairNew uint32 = iota
	pairStarted
	pairCanConfirm
	pairConfirmed
	pairFinished
)

// Keep Java references and the unwrapped seed out of the network wait. The
// background Java worker reads the code and then waits for a signed result.
// The UI thread can confirm the displayed code or cancel without blocking.
type pairing struct {
	ctx     context.Context
	cancel  context.CancelFunc
	phase   atomic.Uint32
	code    chan string
	confirm chan struct{}
	server  chan string
}

func newPairing() *pairing {
	ctx, cancel := context.WithTimeout(context.Background(), discovery.PairWindow)
	return &pairing{
		ctx:     ctx,
		cancel:  cancel,
		code:    make(chan string, 1),
		confirm: make(chan struct{}, 1),
		server:  make(chan string, 1),
	}
}

type joinFunc func(context.Context, string, provider.Identity, string, func(string), <-chan struct{}) (mobile.Peer, error)

func (p *pairing) start(seed []byte, link string, join joinFunc) bool {
	if p.ctx.Err() != nil || !p.phase.CompareAndSwap(pairNew, pairStarted) {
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
		}, p.confirm)
		confirmed := p.phase.Swap(pairFinished) == pairConfirmed
		if err == nil && confirmed && p.ctx.Err() == nil {
			p.server <- string(peer.Descriptor)
		}
	}()
	return true
}

func (p *pairing) confirmCode() bool {
	if p.ctx.Err() != nil || !p.phase.CompareAndSwap(pairCanConfirm, pairConfirmed) {
		return false
	}
	p.confirm <- struct{}{}
	return true
}

func (p *pairing) wait(result <-chan string) string {
	if p.phase.Load() == pairNew {
		return ""
	}
	select {
	case text := <-result:
		if p.ctx.Err() == nil {
			if result == p.code && text != "" {
				p.phase.CompareAndSwap(pairStarted, pairCanConfirm)
			}
			return text
		}
	case <-p.ctx.Done():
	}
	return ""
}
