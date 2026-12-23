package chromeproxy

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
)

// The address describes an outer path, never a target to dial. Only a
// successfully authenticated qcat client for this pinned node is considered.
type homeTarget struct {
	node key.NodePublic
	ip   netip.Addr
}

func (t homeTarget) matches(st *ipnstate.Status) bool {
	if st == nil || len(st.Peer) != 1 || !t.ip.Is4() || !t.ip.IsPrivate() {
		return false
	}
	peer := st.Peer[t.node]
	if peer == nil || peer.PeerRelay != "" {
		return false
	}
	// Relay can contain the home DERP region even when the selected
	// transport is direct. CurAddr is empty while DERP is in use.
	endpoint, err := netip.ParseAddrPort(peer.CurAddr)
	return err == nil && endpoint.Port() != 0 && endpoint.Addr() == t.ip
}

type homeClient interface {
	Peer
	Status() *ipnstate.Status
}

type homeGate struct {
	ctx     context.Context
	target  homeTarget
	client  homeClient
	publish func(Peer)
	mu      sync.Mutex
	online  bool
	active  *homePath
	direct  bool // Immutable, authorized against the local software identity.
	probing *lanProof
	last    *lanProof
	expiry  *time.Timer
}

// Each continuous interval of LAN eligibility owns its own lifetime. Losing
// that path retires existing streams and invalidates previous pool snapshots.
type homePath struct {
	gate   *homeGate
	ctx    context.Context
	cancel context.CancelFunc
}

func (g *homeGate) setOnline(online bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.online = online
	if g.direct {
		if !online || g.ctx.Err() != nil {
			g.revokeLocked()
		}
		return // Only an authenticated, live probe may publish this path.
	}
	g.refreshLocked()
}

func (g *homeGate) watch() {
	// A proxy-only home route needs just a status snapshot. Direct access
	// requires fresh evidence even when all browser connections are idle.
	period := 2 * time.Second
	if g.direct {
		period = proofInterval
	}
	ticker := time.NewTicker(period)
	defer ticker.Stop()
	for {
		select {
		case <-g.ctx.Done():
			g.setOnline(false)
			return
		case <-ticker.C:
			if g.direct {
				g.prove(g.ctx, nil)
				continue
			}
			g.mu.Lock()
			g.refreshLocked()
			g.mu.Unlock()
		}
	}
}

func (g *homeGate) refreshLocked() {
	g.setEligibleLocked(!g.direct && g.online && g.ctx.Err() == nil && g.target.matches(g.client.Status()))
}

func (g *homeGate) setEligibleLocked(eligible bool) {
	if eligible == (g.active != nil) {
		return
	}
	if eligible {
		ctx, cancel := context.WithCancel(g.ctx)
		g.active = &homePath{gate: g, ctx: ctx, cancel: cancel}
		g.publish(g.active)
	} else {
		g.active.cancel()
		g.active = nil
		g.publish(nil)
	}
}

func (p *homePath) current() bool {
	g := p.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active != p {
		return false
	}
	if g.direct {
		if !g.liveLocked() {
			g.revokeLocked()
			return false
		}
		return p.ctx.Err() == nil
	}
	g.refreshLocked()
	return g.active == p && p.ctx.Err() == nil
}

var errHomePath = errors.New("home path unavailable")

func (p *homePath) DialTCPPort(ctx context.Context, port uint16) (net.Conn, error) {
	if p.directMode() || !p.current() {
		return nil, errHomePath
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(p.ctx, cancel)
	defer stop()
	c, err := p.gate.client.DialTCPPort(ctx, port)
	if err != nil {
		return nil, err
	}
	// A successful TCP handshake can use a different path. Check again
	// before the forwarding loop has read any bytes from the browser.
	if !p.current() || ctx.Err() != nil {
		c.Close()
		return nil, errHomePath
	}
	return c, nil
}
