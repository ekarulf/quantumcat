package tailcat

import (
	"context"
	"errors"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

// RefreshNetwork discards stale outer network paths, not application sockets or
// WireGuard identity. Rebind also checks existing DERP connections for liveness.
func (c *Client) RefreshNetwork() error {
	c.renewMu.Lock()
	defer c.renewMu.Unlock()
	c.startMu.Lock()
	defer c.startMu.Unlock()
	if c.closed || c.lb == nil {
		return errors.New("authenticated client is not running")
	}
	if c.PacketDevice != nil {
		// Apple packet providers supply a default-interface hint.
		// Have netmon refresh its snapshot even if no OS event arrived.
		c.lb.sys.NetMon.Get().Poll()
	}
	mc := c.lb.sys.MagicSock.Get()
	mc.Rebind()
	mc.ReSTUN("qcat-recovery")
	return nil
}

// IsDirect reads the route to the paired server without sending any packets.
func (c *Client) IsDirect() bool {
	c.startMu.Lock()
	defer c.startMu.Unlock()
	return !c.closed && c.started && c.lb != nil && c.lb.isDirect()
}

func (b *locoBackend) isDirect() bool {
	p := b.Status().Peer[b.serverPub]
	return p != nil && p.CurAddr != ""
}

// RecheckDirect gives an established client another opportunity to leave
// a relay after roaming. Return true while another attempt is appropriate.
// ReSTUN may have found exactly the same endpoints, which suppresses the
// usual advertisement. Neither a successful TSMP probe nor a connected DERP
// relay implies the peer received the earlier list of UDP candidates.
func (c *Client) RecheckDirect() bool {
	c.startMu.Lock()
	defer c.startMu.Unlock()
	if c.closed || !c.started || c.lb == nil {
		return false
	}
	lb := c.lb
	if lb.isDirect() {
		return false
	}
	// Send our candidates and probe the peer's known candidates right
	// away. TSMP alone is subject to the normal discovery throttle.
	// Ignore the first reply, which can arrive by relay before a UDP pong.
	lb.advertiseEndpoints()
	e := lb.sys.Engine.Get()
	e.Ping(c.serverAddr, tailcfg.PingTSMP, 0, func(*ipnstate.PingResult) {})
	e.Ping(c.serverAddr, tailcfg.PingDisco, 0, func(*ipnstate.PingResult) {})
	return true
}

// Probe checks the encrypted data path, not just the relay/discovery path (which
// can work even after the server has expired our authenticated lease).
func (c *Client) Probe(ctx context.Context) error {
	// TSMP, like UDP, is not retransmitted by WireGuard. A packet sent with an
	// old traffic key while a replacement handshake is starting may be lost.
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	ch := make(chan error, 1)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		c.startMu.Lock()
		if c.closed || c.lb == nil {
			c.startMu.Unlock()
			return errors.New("authenticated client is not running")
		}
		c.lb.sys.Engine.Get().Ping(tcAddrForKey(c.lb.serverPub), tailcfg.PingTSMP, 0, func(r *ipnstate.PingResult) {
			var err error
			if r.Err != "" {
				err = errors.New(r.Err)
			}
			select {
			case ch <- err:
			default:
			}
		})
		c.startMu.Unlock()
		select {
		case err := <-ch:
			return err
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (c *Client) Status() *ipnstate.Status {
	c.startMu.Lock()
	defer c.startMu.Unlock()
	if c.closed || c.lb == nil {
		return nil
	}
	return c.lb.Status()
}

// AuthenticatedPeer is returned only after the caller verifies mutual key confirmation.
type AuthenticatedPeer struct {
	// Identity binds renewals of an existing node to the original PQ identity.
	Identity  [32]byte
	Disco     key.DiscoPublic
	PSK       PresharedKey
	Valid     func() bool
	Installed func(bool)
}

// Renew repeats authentication without recreating the device, netstack, node
// address, or sockets. On success, the client has installed the fresh PSK and
// requested a WireGuard handshake. Traffic can still use existing keys after
// return. A handshake timestamp or successful Probe cannot identify which PSK
// supplied the active traffic keys.
func (c *Client) Renew(ctx context.Context) error {
	c.renewMu.Lock()
	defer c.renewMu.Unlock()
	c.startMu.Lock()
	if c.closed || !c.started || c.lb == nil || c.Bootstrap == nil {
		c.startMu.Unlock()
		return errors.New("authenticated client is not running")
	}
	// Close cancels the exchange before waiting for renewMu to tear down lb.
	lb := c.lb
	ctx, cancel := context.WithCancel(ctx)
	c.cancelRenewal = cancel
	c.startMu.Unlock()
	defer func() {
		cancel()
		c.startMu.Lock()
		c.cancelRenewal = nil
		c.startMu.Unlock()
	}()
	send := func(pkt []byte) error {
		_, err := lb.sys.MagicSock.Get().SendDERPPacketTo(lb.serverPub, lb.derpRegionID(), pkt)
		return err
	}
	auth := c.Renewal
	if auth == nil {
		auth = c.Bootstrap
	}
	psk, err := auth(ctx, send, c.bootstrapInbox)
	defer clear(psk[:])
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if psk.IsZero() {
		return errors.New("renewal returned zero PSK")
	}
	lb.mu.Lock()
	lb.presharedKey = psk
	lb.mu.Unlock()
	lb.sys.Engine.Get().SyncDevicePeer(lb.serverPub)
	lb.sys.Engine.Get().MarkDevicePeerForHandshake(lb.serverPub)
	return nil
}

// Admission is bounded independently of the bootstrap packet queue, so a
// blocked user hook cannot accumulate an unbounded number of goroutines/PSKs.
const maxPendingAdmissions = 64

type bootstrapAdmission struct {
	src       key.NodePublic
	region    tailcfg.DERPRegionID
	node      *tailcfg.Node // nil only for a DERP request without an installed peer
	result    chan []byte   // private stream mailbox, nil for DERP
	reply     []byte
	peer      *AuthenticatedPeer
	cancelled bool // guarded by peerLifecycleMu
}

func (j *bootstrapAdmission) finish(ok bool) {
	if j.peer != nil {
		clear(j.peer.PSK[:])
		if j.peer.Installed != nil {
			j.peer.Installed(ok)
		}
	}
	if j.result != nil {
		if !ok {
			j.reply = nil
		}
		j.result <- j.reply
	}
}

// Both admissions and renewals move a session to the back of the eviction
// order. A sequence keeps the order unambiguous within one clock tick.
// The caller holds b.mu.
func (b *locoBackend) installSessionLocked(src key.NodePublic, peer *AuthenticatedPeer) {
	b.peerPSKs[src] = peer.PSK
	b.peerValid[src] = peer.Valid
	b.peerOwners[src] = peer.Identity
	b.installSequence++
	b.peerInstalled[src] = b.installSequence
}

// completeBootstrapLocked checks the instance even for a cached reply. The
// caller holds peerLifecycleMu through commit and non-blocking reply enqueue.
func (b *locoBackend) completeBootstrapLocked(j *bootstrapAdmission) {
	peer := j.peer
	validPeer := peer == nil || (!peer.PSK.IsZero() && peer.Valid != nil && peer.Valid())
	b.mu.Lock()
	node := b.clients[j.src]
	if b.closed || node != j.node || (node != nil && !b.liveSessionLocked(j.src)) {
		b.mu.Unlock()
		// Removal can race the protocol callback. Invalidate again in
		// case the callback published a pending record after removal.
		if node == nil && j.node != nil && b.bootstrapInvalidate != nil {
			b.bootstrapInvalidate(j.src)
		}
		j.finish(false)
		return
	}
	switch {
	case !validPeer:
		b.mu.Unlock()
		j.finish(false)
		return
	case peer == nil:
		b.mu.Unlock()
	case node != nil:
		// Refresh only this installation. Never recreate the device or
		// application sockets, or change the authenticated owner.
		if peer.Identity == [32]byte{} || b.peerOwners[j.src] != peer.Identity || node.DiscoKey != peer.Disco {
			b.mu.Unlock()
			j.finish(false)
			return
		}
		b.installSessionLocked(j.src, peer)
		b.mu.Unlock()
		b.sys.Engine.Get().SyncDevicePeer(j.src)
	default:
		// Check before eviction. peerLifecycleMu serializes admissions
		// even while removal drops b.mu.
		if !b.clientAddressAvailableLocked(j.src) {
			b.mu.Unlock()
			j.finish(false)
			return
		}
		oldest, owned := oldestSessionForIdentity(b.peerOwners, b.peerInstalled, peer.Identity)
		if owned >= b.maxSessionsPerIdentity {
			b.mu.Unlock()
			b.removeAuthenticatedPeer(oldest)
			b.mu.Lock()
		}
		if b.closed || len(b.peerPSKs) >= MaxSessions {
			b.mu.Unlock()
			j.finish(false)
			return
		}
		b.installSessionLocked(j.src, peer)
		b.addClientLocked(j.src, peer.Disco)
		b.mu.Unlock()
	}
	j.finish(true)
	if j.result == nil && len(j.reply) > 0 {
		// Magicsock queues a copy for its DERP writer. Socket I/O runs
		// independently of the bootstrap worker.
		b.sys.MagicSock.Get().SendDERPPacketTo(j.src, j.region, j.reply)
	}
}

// A cancelled legacy hook retains its slot until it returns, preventing a
// retry from starting a second hook for the same key.
type legacyAdmission struct {
	cancelled bool // guarded by locoBackend.mu
}
