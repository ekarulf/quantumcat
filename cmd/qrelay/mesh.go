package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strings"
	"sync"

	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/netmon"
	"tailscale.com/types/logger"
)

const meshPath = "/derp/mesh"

// The path is public. derpserver authenticates the encrypted ClientInfo
// and requires the mesh key for both WatchConns and ForwardPacket.
func meshHandler(s *derpserver.Server, p *policy) http.Handler {
	native := derpserver.Handler(s)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.HasMeshKey() || !strings.EqualFold(r.Header.Get("Upgrade"), "DERP") {
			http.NotFound(w, r)
			return
		}
		native.ServeHTTP(filteredUpgrade{ResponseWriter: w, allow: p.allowForward, mesh: true}, r)
	})
}

func newMeshClient(s *derpserver.Server, host string) (*derphttp.Client, error) {
	if !s.HasMeshKey() {
		return nil, errors.New("mesh requires a key")
	}
	c, err := derphttp.NewClient(s.PrivateKey(), "https://"+host+meshPath, logger.Discard, netmon.NewStatic())
	if err != nil {
		return nil, err
	}
	c.MeshKey = s.MeshKey()
	c.WatchConnectionChanges = true
	return c, nil
}

// Each direction watches the other relay's local registrations. The upstream
// loop withdraws routes on disconnect and replays registrations on reconnect.
func runMeshPeer(ctx context.Context, s *derpserver.Server, host string, c *derphttp.Client) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() }) // unblock Recv
	defer stop()
	connected, warned := false, false
	add := func(m derp.PeerPresentMessage) {
		// A presence event (including our own) confirms authentication.
		if !connected {
			log.Printf("mesh peer=%s watch=ready", host)
			connected, warned = true, false
		}
		if m.Key != s.PublicKey() && m.Flags&derp.PeerPresentIsMeshPeer == 0 {
			s.AddPacketForwarder(m.Key, c)
		}
	}
	remove := func(m derp.PeerGoneMessage) { s.RemovePacketForwarder(m.Peer, c) }
	failed := func(error) {
		if !warned && ctx.Err() == nil {
			log.Printf("mesh peer=%s watch=unavailable, retrying", host)
		}
		connected, warned = false, true
	}
	c.RunWatchConnectionLoop(ctx, s.PublicKey(), logger.Discard, add, remove, failed)
	if ctx.Err() == nil {
		log.Printf("mesh peer=%s watch=stopped, check for a self-connection", host)
	}
}

func startMesh(ctx context.Context, s *derpserver.Server, peers []string) (func(), error) {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	stop := func() { cancel(); wg.Wait() }
	for _, host := range peers {
		c, err := newMeshClient(s, host)
		if err != nil {
			stop()
			return nil, err
		}
		wg.Go(func() { runMeshPeer(ctx, s, host, c) })
	}
	return stop, nil
}
