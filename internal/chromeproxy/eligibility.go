package chromeproxy

import (
	"context"
	"time"

	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
)

// Match the policy against the key used for authentication. The caller cannot
// substitute a display name or another approved device's public ID.
func (list serverList) allowsDirect(ctx context.Context, id *software.Identity) bool {
	if list.home == nil || len(list.directDevices) == 0 || id == nil {
		return false
	}
	public, err := id.PublicKey(ctx)
	return err == nil && list.directDevices[protocol.ID(public)]
}

const (
	proofInterval = time.Second
	proofTimeout  = 750 * time.Millisecond
	proofLifetime = 2 * time.Second
)

type proofClient interface {
	homeClient
	Probe(context.Context) error
	DiscoPing(context.Context) (*ipnstate.PingResult, error)
}

// Requests may share an in-flight challenge. A completed challenge is never
// reused to authorize a new connection or to authorize a parsed destination.
type lanProof struct {
	started  time.Time
	endpoint string
	cancel   context.CancelFunc
	done     chan struct{}
	path     *homePath
}

func (p *homePath) directMode() bool { return p.gate.direct }

func (p *homePath) verifyDirect(ctx context.Context) bool {
	return p.directMode() && p.gate.prove(ctx, p)
}

// Check both clocks. A suspended device can miss timer deadlines while the
// monotonic clock stands still. A wall clock jump invalidates old evidence.
func fresh(since time.Time, lifetime time.Duration) bool {
	now := time.Now()
	elapsed := now.Sub(since)
	wall := now.Round(0).Sub(since.Round(0))
	return elapsed >= 0 && elapsed < lifetime && wall >= 0 && wall < lifetime
}

func (g *homeGate) endpoint() string {
	st := g.client.Status()
	if !g.target.matches(st) {
		return ""
	}
	return st.Peer[g.target.node].CurAddr
}

func (g *homeGate) liveLocked() bool {
	return g.online && g.ctx.Err() == nil && g.last != nil &&
		fresh(g.last.started, proofLifetime) && g.endpoint() == g.last.endpoint
}

func (g *homeGate) revokeLocked() {
	if g.probing != nil {
		g.probing.cancel()
		g.probing = nil
	}
	if g.expiry != nil {
		g.expiry.Stop()
		g.expiry = nil
	}
	g.last = nil
	g.setEligibleLocked(false)
}

// Probe checks the authenticated data plane. DiscoPing additionally binds a
// fresh transaction to the pinned node's selected UDP address and port. A
// cached route, a DERP response and a peer-relayed pong prove no LAN presence.
func checkLAN(ctx context.Context, c proofClient, node key.NodePublic, endpoint string) bool {
	if c.Probe(ctx) != nil || ctx.Err() != nil {
		return false
	}
	pong, err := c.DiscoPing(ctx)
	return err == nil && ctx.Err() == nil && pong != nil && pong.Err == "" &&
		!pong.IsLocalIP && pong.DERPRegionID == 0 && pong.DERPRegionCode == "" && pong.PeerRelay == "" &&
		pong.NodeIP == tailcat.NodeAddress(node).String() && pong.Endpoint == endpoint
}

// Only the monitor (requested == nil) can establish a new interval of
// eligibility. Requests using a retired snapshot cannot revive their route.
func (g *homeGate) prove(ctx context.Context, requested *homePath) bool {
	if ctx.Err() != nil {
		return false
	}
	g.mu.Lock()
	if !g.direct || !g.online || g.ctx.Err() != nil || (requested != nil && requested != g.active) {
		g.mu.Unlock()
		return false
	}
	endpoint := g.endpoint()
	if endpoint == "" || (g.last != nil && (g.last.endpoint != endpoint || !fresh(g.last.started, proofLifetime))) {
		g.revokeLocked()
		g.mu.Unlock()
		return false
	}
	attempt := g.probing
	if attempt == nil {
		probeCtx, cancel := context.WithTimeout(g.ctx, proofTimeout)
		attempt = &lanProof{started: time.Now(), endpoint: endpoint, cancel: cancel, done: make(chan struct{})}
		g.probing = attempt
		g.mu.Unlock()

		c, ok := g.client.(proofClient)
		valid := ok && checkLAN(probeCtx, c, g.target.node, endpoint)
		g.mu.Lock()
		if g.probing == attempt {
			g.probing = nil
			// A delayed timer (for example, during suspend) must not allow
			// a late response to renew a path whose evidence already expired.
			continuous := g.last == nil || fresh(g.last.started, proofLifetime)
			if valid && continuous && g.online && probeCtx.Err() == nil && fresh(attempt.started, proofTimeout) && g.endpoint() == endpoint {
				g.acceptLocked(attempt)
			} else {
				g.revokeLocked()
			}
		}
		cancel()
		close(attempt.done)
		g.mu.Unlock()
	} else {
		g.mu.Unlock()
		select {
		case <-ctx.Done():
			return false
		case <-g.ctx.Done():
			return false
		case <-attempt.done:
		}
	}
	return ctx.Err() == nil && attempt.path != nil && (requested == nil || requested == attempt.path) &&
		fresh(attempt.started, proofTimeout) && attempt.path.current()
}

func (g *homeGate) acceptLocked(attempt *lanProof) {
	if g.expiry != nil {
		g.expiry.Stop()
	}
	g.last = attempt
	// Use an independent deadline so a blocked monitor cannot leave open
	// connections running on expired evidence.
	g.expiry = time.AfterFunc(proofLifetime-time.Since(attempt.started), func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.last == attempt {
			g.revokeLocked()
		}
	})
	g.setEligibleLocked(true)
	attempt.path = g.active
}
