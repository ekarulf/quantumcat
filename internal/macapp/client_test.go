package macapp

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"testing"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/types/key"
)

func TestSharedServerReads(t *testing.T) {
	node := key.NewNode()
	info := tailcat.ConnInfo{ServerPublic: tailcat.NodePublic{NodePublic: node.Public()},
		ServerDiscoPublic: tailcat.DiscoPublicForNode(node), RegionID: 1}
	pub := make([]byte, mldsa.MLDSA87PublicKeySize)
	peer := config.Peer{Version: config.PeerVersion, Name: "Lab", PublicKey: pub,
		PeerID: protocol.ID(pub).String(), Endpoint: info.Addr()}
	descriptor, err := json.Marshal(peer)
	if err != nil {
		t.Fatal(err)
	}
	index, data := []byte("[\"Lab\"]"), descriptor
	c := Client{ctx: t.Context(), read: func(ctx context.Context, name string) ([]byte, error) {
		if ctx != t.Context() {
			t.Fatal("lookup should pass the parent context through to the helper")
		}
		if name == "" {
			return index, nil
		}
		if data == nil {
			return nil, errors.New("revoked")
		}
		return data, nil
	}}
	if peers, err := c.Peers(); err != nil || len(peers) != 1 || peers[0].PeerID != peer.PeerID {
		t.Fatalf("list: %v", err)
	}
	if got, err := c.Peer("lab"); err != nil || got.Name != "Lab" {
		t.Fatalf("lookup: %v", err)
	}
	for _, name := range []string{"", "different", "../Lab"} {
		if _, err := c.Peer(name); err == nil {
			t.Errorf("accepted %q", name)
		}
	}
	for _, bad := range []string{"null", "{}", "[\"Lab\",\"Lab\"]"} {
		index = []byte(bad)
		if _, err := c.Peers(); err == nil {
			t.Errorf("accepted index %s", bad)
		}
	}
	peer.PeerID = "wrong"
	wrong, _ := json.Marshal(peer)
	for _, invalid := range [][]byte{wrong, append(descriptor, '{'), nil} {
		data = invalid
		if _, err := c.Peer("Lab"); err == nil {
			t.Fatal("served a missing or invalid pin from cache")
		}
	}
}
