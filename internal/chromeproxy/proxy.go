// Package chromeproxy forwards a single HTTP proxy over an Android VPN.
// The Android service supplies packets to Device, owns peer lifetimes and
// cancels the context on network changes. Only a verified home path for
// an approved device may open a connection directly to a website.
package chromeproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/tailscale/tailcat"
)

const Port uint16 = 4750

type Peer interface {
	DialTCPPort(context.Context, uint16) (net.Conn, error)
}

type directPath interface {
	Peer
	directMode() bool
	verifyDirect(context.Context) bool
	directContext() context.Context
}

func (p *homePath) directContext() context.Context { return p.ctx }

type Frontend struct {
	Device   *device
	listener net.Listener
	onDirect func()
}

// Serve owns the listener. The caller stops packet I/O and closes Device after
// Serve returns. candidates provides an immutable snapshot of ready peers.
// Never retry a stream after sending any of its bytes, even on HTTP denial.
func (f *Frontend) Serve(ctx context.Context, candidates func() []Peer) error {
	return f.serve(ctx, func(ctx context.Context, client net.Conn, trace streamTrace) {
		forwardWithStatus(ctx, client, candidates(), f.onDirect, trace)
	})
}

// servePool keeps an early stream inside the worker limit until a path is
// eligible. Do not read any browser bytes or transfer a stream across VPN
// sessions. Newly eligible direct paths still require proof before use.
func (f *Frontend) servePool(ctx context.Context, pool *peerPool) error {
	return f.serve(ctx, func(ctx context.Context, client net.Conn, trace streamTrace) {
		defer client.Close()
		var tried peerAttempts
		peer := pool.waitCandidate(ctx, trace, &tried)
		for peer != nil {
			if tryPeer(ctx, client, peer, f.onDirect, trace) {
				return
			}
			peer, _ = pool.next(&tried)
		}
	})
}

func (f *Frontend) serve(ctx context.Context, handle func(context.Context, net.Conn, streamTrace)) error {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(ctx, func() { f.listener.Close() })
	var workers sync.WaitGroup
	defer func() {
		cancel()
		if stop() {
			f.listener.Close()
		}
		workers.Wait()
	}()
	slots := make(chan struct{}, 64)
	diag := diagnostics(ctx)
	for {
		client, err := f.listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
		diag.record(func(s *DiagnosticSnapshot) { s.Accepted++ })
		trace := diag.newStream()
		select {
		case slots <- struct{}{}:
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { <-slots }()
				handle(ctx, client, trace)
			}()
		default:
			diag.record(func(s *DiagnosticSnapshot) { s.Busy++ })
			trace.event("Local proxy at capacity")
			client.Close()
		}
	}
}

func forward(ctx context.Context, client net.Conn, candidates []Peer) {
	forwardWithStatus(ctx, client, candidates, nil, diagnostics(ctx).newStream())
}

func forwardWithStatus(ctx context.Context, client net.Conn, candidates []Peer, onDirect func(), trace streamTrace) {
	defer client.Close()
	diag := diagnostics(ctx)
	if len(candidates) == 0 {
		diag.record(func(s *DiagnosticSnapshot) { s.NoPeer++ })
		trace.event("No eligible route")
	}
	for _, peer := range candidates {
		if tryPeer(ctx, client, peer, onDirect, trace) {
			return
		}
	}
}

// tryPeer returns false only when it is safe to try a different route.
// Once the browser stream is handed to either proxy, never replay it,
// even on a denial, a timeout or a transport failure.
func tryPeer(ctx context.Context, client net.Conn, peer Peer, onDirect func(), trace streamTrace) bool {
	diag := diagnostics(ctx)
	if ctx.Err() != nil {
		return true
	}
	if path, ok := peer.(directPath); ok && path.directMode() {
		// Only fail over to Smokescreen before reading any browser data.
		if !path.verifyDirect(ctx) {
			trace.event("Direct path unavailable")
			return false
		}
		direct, cancel := context.WithCancel(ctx)
		defer cancel()
		lifetime := path.directContext()
		stop := context.AfterFunc(lifetime, cancel)
		defer stop()
		if lifetime.Err() == nil && direct.Err() == nil {
			serveDirect(direct, client, path.verifyDirect, func() {
				trace.event("Direct connection opened")
				if onDirect != nil {
					onDirect()
				}
			})
		}
		return true
	}
	attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
	server, err := diag.dial(attempt, peer, trace)
	cancel()
	if err != nil {
		return false
	}
	defer server.Close()
	closeBoth := func() { client.Close(); server.Close() }
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	var home context.Context
	if path, ok := peer.(*homePath); ok {
		// Never replay an established stream through a different peer.
		// Close both directions when the LAN path goes away.
		home = path.ctx
		stopHome := context.AfterFunc(home, closeBoth)
		defer stopHome()
		if home.Err() != nil {
			return true
		}
	}
	if ctx.Err() == nil {
		diag.proxy(ctx, home, client, server, trace)
	}
	return true
}

// Bound the initial proxy exchange, including a browser that never writes
// or an upstream that accepts but sends only a partial CONNECT response.
// Established tunnels have no such deadline.
const proxyReplyTimeout = 30 * time.Second

func relayProxy(client, server net.Conn, trace streamTrace, sent, received func([]byte) bool, done func(bool, error)) {
	abort := func() { client.Close(); server.Close() }
	timer := time.AfterFunc(proxyReplyTimeout, func() {
		trace.event("Proxy reply timed out")
		abort()
	})
	defer timer.Stop()

	// Detect only the end of the first reply headers across successful
	// writes. Do not retain headers or inspect the subsequent TLS stream.
	const end = "\r\n\r\n"
	matched := 0
	tailcat.ProxyConnsTracked(client, server, sent, func(b []byte) bool {
		if received != nil && !received(b) {
			received = nil
		}
		if matched < len(end) {
			for _, c := range b {
				if c == end[matched] {
					matched++
					if matched == len(end) {
						timer.Stop()
						break
					}
				} else if c == end[0] {
					matched = 1
				} else {
					matched = 0
				}
			}
		}
		return received != nil || matched < len(end)
	}, func(upload bool, err error) {
		if done != nil {
			done(upload, err)
		}
		// EOF propagates a normal half-close. A failed copy must also
		// unblock the other direction, even on TCP with CloseWrite.
		if err != nil && !errors.Is(err, io.EOF) {
			abort()
		}
	})
}
