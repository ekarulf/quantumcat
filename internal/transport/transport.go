package transport

import (
	"bytes"
	"context"
	"errors"
	"iter"
	"time"

	"github.com/ekarulf/quantumcat/internal/crypto/provider"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/tailscale/tailcat"
	"go4.org/mem"
	"tailscale.com/types/key"
)

const (
	SessionLifetime = time.Hour
	RenewInterval   = 45 * time.Minute
)

func Keys(node key.NodePrivate) protocol.Keys {
	wg := node.Public().Raw32()
	disco := tailcat.DiscoPublicForNode(node).Raw32()
	return protocol.Keys{WG: wg, Disco: disco}
}
func Server(identity provider.Identity, pub []byte, node key.NodePrivate, authorized iter.Seq2[protocol.PeerID, []byte]) *tailcat.Server {
	return serverWithLifetime(identity, pub, node, authorized, SessionLifetime)
}

// The monotonic clock can stop while a Mac sleeps. Keep both readings
// from the same instant so sleep counts and a clock rollback cannot
// extend a lease beyond its original monotonic deadline.
type serverLease struct {
	start, wallStart time.Time
	lifetime         time.Duration
}

func newServerLease(now time.Time, lifetime time.Duration) serverLease {
	return serverLease{start: now, wallStart: now.Round(0), lifetime: lifetime}
}

func (l serverLease) valid(now time.Time) bool {
	elapsed, wall := now.Sub(l.start), now.Sub(l.wallStart)
	return elapsed >= 0 && elapsed < l.lifetime && wall >= 0 && wall < l.lifetime
}

func serverWithLifetime(identity provider.Identity, pub []byte, node key.NodePrivate, authorized iter.Seq2[protocol.PeerID, []byte], lifetime time.Duration) *tailcat.Server {
	p := &protocol.Server{Identity: identity, Public: pub, Keys: Keys(node), Authorized: authorized}
	var server *tailcat.Server
	server = &tailcat.Server{
		BootstrapCleanup:    func() { p.Expire(time.Now()) },
		BootstrapInvalidate: func(src key.NodePublic) { p.InvalidateSource(src.Raw32()) },
		BootstrapClose:      p.Close,
		ValidBootstrapFrame: protocol.ValidFrame,
		Key:                 node, DisablePresharedKey: true,
		Bootstrap: func(src key.NodePublic, b []byte) ([]byte, *tailcat.AuthenticatedPeer) {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			owner, disco, active := server.BootstrapBinding(src)
			reply, session := p.HandleBound(ctx, src.Raw32(), b, time.Now(), protocol.Binding{
				Active: active, Peer: protocol.PeerID(owner), Disco: disco.Raw32(),
			})
			if session == nil {
				return reply, nil
			}
			peer := &tailcat.AuthenticatedPeer{Identity: [32]byte(session.Peer), Disco: key.DiscoPublicFromRaw32(mem.B(session.Keys.Disco[:])), PSK: tailcat.PresharedKey(session.PSK), Installed: session.Installed}
			id := session.Peer
			pinned := append([]byte(nil), protocol.Lookup(authorized, id)...)
			lease := newServerLease(time.Now(), lifetime)
			peer.Valid = func() bool {
				return lease.valid(time.Now()) && len(pinned) > 0 && bytes.Equal(protocol.Lookup(authorized, id), pinned)
			}
			clear(session.PSK[:])
			return reply, peer
		},
	}
	return server
}
func Client(identity provider.Identity, newKEM provider.NewKEM, pub []byte, endpoint tailcat.Addr) (*tailcat.Client, error) {
	ci, err := tailcat.ParseAddr(endpoint)
	if err != nil {
		return nil, err
	}
	if !ci.PresharedKey.IsZero() {
		return nil, errors.New("endpoint contains a bearer PSK")
	}
	node := key.NewNode()
	c := tailcat.NewClient(endpoint)
	c.Key = node
	c.Renewal = func(ctx context.Context, send func([]byte) error, recv <-chan []byte) (tailcat.PresharedKey, error) {
		return renewClient(ctx, c, c.IsDirect(), send, recv)
	}
	c.Bootstrap = func(ctx context.Context, send func([]byte) error, recv <-chan []byte) (tailcat.PresharedKey, error) {
		ctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
		defer cancel()
		remote := protocol.Keys{WG: ci.ServerPublic.Raw32(), Disco: ci.ServerDiscoPublic.Raw32()}
		handshake, hello, err := protocol.NewClient(ctx, identity, newKEM, pub, Keys(node), remote, time.Now())
		if err != nil {
			return tailcat.PresharedKey{}, err
		}
		defer handshake.Close()
		return exchange(ctx, handshake, hello, send, recv)
	}
	return c, nil
}

// Bootstrap and renewal share one outstanding packet, one retry clock and
// the same proof checks. A path change never calls NewClient again.
func exchange(ctx context.Context, handshake *protocol.Client, packet []byte, send func([]byte) error, recv <-chan []byte) (tailcat.PresharedKey, error) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var psk [32]byte
	defer clear(psk[:])
	finishing := false
	if err := send(packet); err != nil {
		return tailcat.PresharedKey{}, err
	}
	var events <-chan streamEvent
	r, _ := ctx.Value(renewalKey{}).(*renewal)
	if r != nil && r.started {
		events = r.events
	}
	for {
		var reply []byte
		transmit := send
		select {
		case <-ctx.Done():
			return tailcat.PresharedKey{}, ctx.Err()
		case <-ticker.C:
			// The stream may still be connecting, stalled, or gone.
			// Retry on DERP regardless, and keep the tunnel eligible.
			if events != nil {
				r.open()
				if r.out != nil {
					if err := r.sendStream(send, packet); err != nil {
						return tailcat.PresharedKey{}, err
					}
				}
			}
		case event := <-events:
			if event.frame == nil {
				r.opening = false
				r.out = event.out
			}
			if r.out != nil {
				transmit = func(frame []byte) error { return r.sendStream(send, frame) }
			}
			// On open, send the current packet over SOCKS. On failure,
			// send the identical packet over DERP without waiting for a tick.
			reply = event.frame
		case frame, ok := <-recv:
			if !ok {
				recv = nil
				continue
			}
			reply = frame
			if reply == nil {
				continue
			}
		}
		if reply != nil {
			if finishing {
				if handshake.Accepted(reply) {
					if err := ctx.Err(); err != nil {
						return tailcat.PresharedKey{}, err
					}
					return tailcat.PresharedKey(psk), nil
				}
				continue
			}
			var finish []byte
			var err error
			psk, finish, err = handshake.Complete(ctx, reply)
			if err != nil {
				continue
			}
			packet = finish
			finishing = true
		}
		if err := transmit(packet); err != nil {
			return tailcat.PresharedKey{}, err
		}
	}
}
