package tailcat

import (
	"testing"

	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/netmap"
)

func TestEndpointAdvertisementRecipients(t *testing.T) {
	first := &tailcfg.Node{Key: key.NewNode().Public(), DiscoKey: key.NewDisco().Public()}
	second := &tailcfg.Node{Key: key.NewNode().Public(), DiscoKey: key.NewDisco().Public()}
	b := &locoBackend{
		clients: map[key.NodePublic]*tailcfg.Node{first.Key: first, second.Key: second},
		nm:      &netmap.NetworkMap{Peers: []tailcfg.NodeView{first.View(), second.View()}},
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	if got := b.endpointPeersLocked(second.Key); len(got) != 1 || got[0].Key() != second.Key || got[0].DiscoKey() != second.DiscoKey {
		t.Fatalf("client admission should advertise only to the new client, got %v", got)
	}
	if got := b.endpointPeersLocked(key.NodePublic{}); len(got) != 2 || got[0].Key() != first.Key || got[1].Key() != second.Key {
		t.Fatalf("endpoint change should advertise to both clients, got %v", got)
	}

	// The client was evicted before the advertisement goroutine ran.
	delete(b.clients, second.Key)
	b.nm.Peers = b.nm.Peers[:1]
	if got := b.endpointPeersLocked(second.Key); len(got) != 0 {
		t.Fatalf("evicted client should have no recipients, got %v", got)
	}
}
