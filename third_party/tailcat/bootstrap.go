package tailcat

import (
	"net"
	"sync"
	"time"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/util/mak"
)

const (
	maxRenewalStreams        = 64
	maxRenewalStreamsPerPeer = 2
	maxRenewalFrameSize      = 32 << 10 // QCAT v1 packet limit
	renewalExchangeTimeout   = 10 * time.Second
)

// OpenRenewal reserves a stream for the authenticated peer at a TCP connection's
// RemoteAddr. Use only on connections accepted by this server. The caller owns
// framing, socket deadlines and I/O, and must call release when done. A nil
// response ends the stream. Release also interrupts an outstanding exchange.
func (s *Server) OpenRenewal(remote net.Addr) (exchange func([]byte) []byte, release func(), ok bool) {
	b := s.lb
	addr, tcp := remote.(*net.TCPAddr)
	if b == nil || b.enqueueBootstrap == nil || !tcp || addr == nil {
		return nil, nil, false
	}

	b.peerLifecycleMu.Lock()
	defer b.peerLifecycleMu.Unlock()
	b.mu.Lock()
	defer b.mu.Unlock()
	src, found := b.clientByIP[addr.AddrPort().Addr()]
	if !found || b.renewalCount >= maxRenewalStreams ||
		b.renewalStreams[src] >= maxRenewalStreamsPerPeer || !b.liveSessionLocked(src) {
		return nil, nil, false
	}
	node := b.clients[src]
	b.renewalCount++
	mak.Set(&b.renewalStreams, src, b.renewalStreams[src]+1)
	done := make(chan struct{})
	release = sync.OnceFunc(func() {
		close(done)
		b.mu.Lock()
		defer b.mu.Unlock()
		b.renewalCount--
		b.renewalStreams[src]--
		if b.renewalStreams[src] == 0 {
			delete(b.renewalStreams, src)
		}
	})
	exchange = func(packet []byte) []byte {
		if len(packet) > maxRenewalFrameSize {
			return nil
		}
		// Each request has its own one-slot mailbox. Neither a stalled reader
		// nor a caller that has already gone away can block the worker.
		result := make(chan []byte, 1)
		if !b.enqueueBootstrap(bootstrapPacket{src: src, packet: packet, stream: node, result: result, done: done}) {
			return nil
		}
		select {
		case reply := <-result:
			return reply
		case <-done:
		case <-b.bootstrapDone:
		case <-time.After(renewalExchangeTimeout):
		}
		return nil
	}
	return exchange, release, true
}

// BootstrapBinding returns the identity and discovery key of the current live
// installation. Call before taking protocol locks in Bootstrap. The worker
// independently verifies the captured node instance before commit or reply.
func (s *Server) BootstrapBinding(src key.NodePublic) (identity [32]byte, disco key.DiscoPublic, active bool) {
	b := s.lb
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.liveSessionLocked(src) {
		return
	}
	return b.peerOwners[src], b.clients[src].DiscoKey, true
}

// liveSessionLocked requires b.mu. Valid checks both the lease and authorization.
func (b *locoBackend) liveSessionLocked(src key.NodePublic) bool {
	valid := b.peerValid[src]
	return !b.closed && b.clients[src] != nil && !b.peerPSKs[src].IsZero() && valid != nil && valid()
}

// UpdateAuthorization publishes an in-memory authorization change atomically
// with respect to peer installation and cached reply decisions. The callback
// must release its own locks before returning and must not call Server methods.
func (s *Server) UpdateAuthorization(update func()) {
	b := s.lb
	if b == nil {
		update()
		return
	}
	b.peerLifecycleMu.Lock()
	defer b.peerLifecycleMu.Unlock()
	update()
	b.removeInvalidSessionsLocked()
}

// removeInvalidSessionsLocked batches route changes under peerLifecycleMu.
// Invoke invalidation and resync WireGuard only after releasing b.mu.
func (b *locoBackend) removeInvalidSessionsLocked() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	var removed []key.NodePublic
	for k, valid := range b.peerValid {
		if valid == nil || !valid() {
			b.deleteClientLocked(k)
			removed = append(removed, k)
		}
	}
	if len(removed) > 0 && b.nm != nil {
		b.setNetworkMapLocked()
	}
	b.mu.Unlock()
	for _, k := range removed {
		if b.bootstrapInvalidate != nil {
			b.bootstrapInvalidate(k)
		}
		b.sys.Engine.Get().SyncDevicePeer(k)
	}
}

type bootstrapPacket struct {
	src    key.NodePublic
	region tailcfg.DERPRegionID
	packet []byte

	// Only tunnel input has an instance binding and a private reply channel.
	stream *tailcfg.Node
	result chan []byte
	done   <-chan struct{}
}

type admissionResult struct {
	job     *bootstrapAdmission
	allowed bool
}

// startBootstrap shares one bounded queue and one serialized protocol worker
// between DERP packets and all renewal streams.
func (b *locoBackend) startBootstrap(s *Server) {
	b.bootstrapInvalidate = s.BootstrapInvalidate
	b.bootstrapDone = make(chan struct{})
	b.bootstrapStopped = make(chan struct{})
	inbox := make(chan bootstrapPacket, 64)
	admitted := make(chan admissionResult, maxPendingAdmissions)
	var inboxMu sync.Mutex
	queued := make(map[key.NodePublic]int)
	b.enqueueBootstrap = func(p bootstrapPacket) bool {
		select {
		case <-p.done:
			return false
		case <-b.bootstrapDone:
			return false
		default:
		}
		if len(p.packet) < 4 || string(p.packet[:4]) != "QCAT" ||
			(s.ValidBootstrapFrame != nil && !s.ValidBootstrapFrame(p.packet)) {
			return false
		}
		inboxMu.Lock()
		defer inboxMu.Unlock()
		if queued[p.src] >= 4 || len(inbox) == cap(inbox) {
			return false
		}
		queued[p.src]++
		p.packet = append([]byte(nil), p.packet...)
		// The only producers hold inboxMu, so the available slot is ours.
		inbox <- p
		return true
	}

	go func() {
		defer close(b.bootstrapStopped)
		defer func() {
			b.peerLifecycleMu.Lock()
			defer b.peerLifecycleMu.Unlock()
			for k, job := range b.admissions {
				job.finish(false)
				delete(b.admissions, k)
			}
		}()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-b.bootstrapDone:
				return
			case <-ticker.C:
				if s.BootstrapCleanup != nil {
					s.BootstrapCleanup()
				}
				b.peerLifecycleMu.Lock()
				b.removeInvalidSessionsLocked()
				b.peerLifecycleMu.Unlock()
			case result := <-admitted:
				b.peerLifecycleMu.Lock()
				job := result.job
				delete(b.admissions, job.src)
				if result.allowed && !job.cancelled {
					b.completeBootstrapLocked(job)
				} else {
					job.finish(false)
				}
				b.peerLifecycleMu.Unlock()
			case p := <-inbox:
				inboxMu.Lock()
				queued[p.src]--
				if queued[p.src] == 0 {
					delete(queued, p.src)
				}
				inboxMu.Unlock()
				b.processBootstrap(s, p, admitted)
			}
		}
	}()
}

func (b *locoBackend) processBootstrap(s *Server, p bootstrapPacket, admitted chan<- admissionResult) {
	select {
	case <-p.done:
		return
	case <-b.bootstrapDone:
		return
	default:
	}
	// Capture the instance on both paths. Only a DERP packet that began
	// without an installed node may enter the admission branch.
	b.peerLifecycleMu.Lock()
	b.mu.Lock()
	node := b.clients[p.src]
	drop := b.closed || b.admissions[p.src] != nil ||
		(p.stream != nil && p.stream != node) || (node != nil && !b.liveSessionLocked(p.src))
	b.mu.Unlock()
	b.peerLifecycleMu.Unlock()
	if drop {
		if p.result != nil {
			p.result <- nil
		}
		return
	}

	// Expensive protocol work runs with neither backend lock held. A finish
	// already selected for installation can be retried over either path even
	// when its original stream goes away while processing it.
	reply, peer := s.Bootstrap(p.src, p.packet)
	job := &bootstrapAdmission{src: p.src, region: p.region, node: node, reply: reply, peer: peer, result: p.result}
	b.peerLifecycleMu.Lock()
	defer b.peerLifecycleMu.Unlock()
	if peer == nil || node != nil || b.allowClient == nil {
		b.completeBootstrapLocked(job)
		return
	}
	select {
	case <-b.bootstrapDone:
		job.finish(false)
		return
	default:
	}
	if peer.PSK.IsZero() || peer.Valid == nil || !peer.Valid() || len(b.admissions) >= maxPendingAdmissions {
		job.finish(false)
		return
	}
	mak.Set(&b.admissions, p.src, job)
	go func() {
		allowed := b.allowClient(job.src)
		select {
		case admitted <- admissionResult{job, allowed}:
		case <-b.bootstrapDone:
		}
	}()
}
