package mobile

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/transport"
	"github.com/tailscale/tailcat"
)

var errTrust = errors.New("pairing removed, changed or unreadable")

// One Session owns exactly one tunnel, including during asynchronous startup.
// Close waits for all crypto callbacks so the caller can then release its keys.
type Session struct {
	*Device
	LocalAddress, RemoteAddress string
	PeerName                    string // From the same pinned descriptor as RemoteAddress.
	client                      *tailcat.Client
	relay                       *config.RelayMap
	ctx                         context.Context
	cancel                      context.CancelFunc
	pinPath                     string
	pinned                      []byte
	mu                          sync.Mutex
	started                     bool
	ready                       atomic.Bool
	wg                          sync.WaitGroup
	finish                      sync.Once
	refresh, renew              chan struct{}
	lastRenewal                 atomic.Int64
	nextStream                  atomic.Uint64
	stream                      atomic.Pointer[renewalConn]
	directAttempts              atomic.Int64
	recovering                  atomic.Bool
}

func New(identity provider.Identity, kem provider.NewKEM, path, peerID, identityID string) (*Session, error) {
	data, err := readPin(path)
	if err != nil {
		return nil, errTrust
	}
	peer, remote, err := parse(data)
	if err != nil {
		return nil, err
	}
	public, err := identity.PublicKey(context.Background())
	if err != nil {
		return nil, err
	}
	if peer.PeerID != peerID || protocol.ID(public).String() != identityID {
		return nil, errTrust
	}
	c, err := transport.Client(identity, kem, peer.PublicKey, peer.Endpoint)
	if err != nil {
		return nil, err
	}
	local := tailcat.NodeAddress(c.PublicKey())
	if local == remote {
		return nil, errors.New("conflicting tunnel addresses")
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Session{Device: newDevice(local, remote), LocalAddress: local.String(), RemoteAddress: remote.String(), PeerName: peer.Name,
		client: c, relay: peer.Relay, pinPath: path, pinned: data, ctx: ctx, cancel: cancel, refresh: make(chan struct{}, 1), renew: make(chan struct{}, 1)}
	c.PacketDevice = s.Device
	c.Logf = func(string, ...any) {}
	// Match the CLI's trust checks around every handshake and retransmit.
	auth := c.Bootstrap
	c.Bootstrap = func(ctx context.Context, send func([]byte) error, recv <-chan []byte) (tailcat.PresharedKey, error) {
		if !s.trusted() {
			return tailcat.PresharedKey{}, errTrust
		}
		psk, err := auth(ctx, func(packet []byte) error {
			if !s.trusted() {
				return errTrust
			}
			return send(packet)
		}, recv)
		if !s.trusted() {
			clear(psk[:])
			return tailcat.PresharedKey{}, errTrust
		}
		return psk, err
	}
	return s, nil
}

// SetSystemAddress lets several sessions share one local IPv6 address on
// the system tunnel. LocalAddress remains this session's wire address.
func (s *Session) SetSystemAddress(address string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started || s.ctx.Err() != nil {
		return errors.New("cannot change the system address after start or close")
	}
	addr, err := netip.ParseAddr(address)
	if err != nil || addr.Zone() != "" || !netip.MustParsePrefix("fd7a:7163:6174::/48").Contains(addr) ||
		addr.As16() == s.Device.remote {
		return errors.New("invalid or conflicting system tunnel address")
	}
	s.Device.mu.Lock()
	defer s.Device.mu.Unlock()
	s.Device.system = addr.As16()
	return nil
}

func (s *Session) trusted() bool {
	data, err := readPin(s.pinPath)
	if err != nil || !bytes.Equal(data, s.pinned) {
		s.cancel()
		s.Device.Close()
		return false
	}
	return true
}

func (s *Session) Start() error {
	s.mu.Lock()
	if s.started || s.ctx.Err() != nil {
		s.mu.Unlock()
		return errors.New("tunnel already started or closed")
	}
	s.started = true
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()
	ctx, cancel := context.WithTimeout(s.ctx, 35*time.Second)
	defer cancel()
	if !s.trusted() {
		return errTrust
	}
	if err := transport.Connect(ctx, s.client, s.relay); err != nil {
		return err
	}
	if err := s.client.Probe(ctx); err != nil {
		return err
	}
	if !s.trusted() {
		return errTrust
	}
	s.wg.Go(func() {
		transport.MaintainWithEvents(s.ctx, s.client, transport.Maintenance{
			PathChanged: s.refresh, RenewNow: s.renew, Recovering: s.recovering.Store,
			IsDirect: s.client.IsDirect,
			RecheckDirect: func() bool {
				if !s.client.RecheckDirect() {
					return false
				}
				s.directAttempts.Add(1)
				return true
			},
			Renewed: func(at time.Time) { s.lastRenewal.Store(at.Unix()) },
		})
	})
	s.wg.Go(s.monitor)
	s.ready.Store(true)
	return s.ctx.Err()
}

func (s *Session) monitor() {
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-tick.C:
			if !s.trusted() {
				return
			}
		}
	}
}

func (s *Session) NetworkChanged() {
	select {
	case s.refresh <- struct{}{}:
	default:
	}
}

func (s *Session) RequestRenewal() {
	select {
	case s.renew <- struct{}{}:
	default:
	}
}

// LastRenewal returns zero until an authenticated renewal and probe succeed.
func (s *Session) LastRenewal() int64 { return s.lastRenewal.Load() }

// DirectAttempts excludes status checks when a direct path is already in use.
func (s *Session) DirectAttempts() int64 { return s.directAttempts.Load() }

// Cancel wakes packet readers without waiting on the crypto or network
// workers. The provider can then schedule Close and keep forwarding packets
// for its other sessions while this one drains.
func (s *Session) Cancel() {
	s.mu.Lock()
	s.cancel()
	s.mu.Unlock()
	s.Device.Close()
}

func (s *Session) Close() {
	s.finish.Do(func() {
		s.Cancel()
		s.wg.Wait()
		s.client.Close()
	})
}
