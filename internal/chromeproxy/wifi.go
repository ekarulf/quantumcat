package chromeproxy

import (
	"context"
	"net"
	"sync"
	"time"
)

// A Wi-Fi grant lasts at most one network session. Keep the names on the
// platform side. A negative or unknown result permanently retires this path.
type wifiPath struct {
	ctx     context.Context
	cancel  context.CancelFunc
	mu      sync.Mutex
	allowed func() bool
	ready   func(bool)
}

func newWiFiPath(ctx context.Context, direct bool, allowed func() bool, ready func(bool)) *wifiPath {
	enabled := direct && allowed != nil && ctx.Err() == nil && allowed() && ctx.Err() == nil
	if ready != nil {
		ready(enabled)
	}
	if !enabled {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	return &wifiPath{ctx: ctx, cancel: cancel, allowed: allowed, ready: ready}
}

func (p *wifiPath) directMode() bool               { return true }
func (p *wifiPath) directContext() context.Context { return p.ctx }
func (p *wifiPath) DialTCPPort(context.Context, uint16) (net.Conn, error) {
	return nil, errHomePath
}

func (p *wifiPath) verifyDirect(ctx context.Context) bool {
	return p.refresh() && ctx.Err() == nil
}

func (p *wifiPath) refresh() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.allowed == nil {
		return false
	}
	// Serialize the monitor and per-request checks. Once any check fails,
	// close existing streams and invalidate even previously issued snapshots.
	valid := p.ctx.Err() == nil && p.allowed()
	if !valid || p.ctx.Err() != nil {
		p.allowed = nil
		p.cancel()
		if p.ready != nil {
			p.ready(false)
		}
		return false
	}
	return true
}

func (p *wifiPath) watch() {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-p.ctx.Done():
		case <-ticker.C:
		}
		if !p.refresh() {
			return
		}
	}
}
