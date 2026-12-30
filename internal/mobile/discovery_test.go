package mobile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/tailscale/tailcat"
	"tailscale.com/types/key"
)

func TestDiscoveryImportAndShare(t *testing.T) {
	pin, info := testPeer(t)
	saved, err := json.Marshal(pin)
	if err != nil {
		t.Fatal(err)
	}
	// A signed registration may select a different relay and omit a local alias.
	got := pin
	got.Name = "another-name"
	info.RegionID++
	got.Endpoint = info.Addr()
	other, _ := testPeer(t)
	var requests int
	fetch := func(ctx context.Context, url string) (config.Peer, error) {
		requests++
		if url != "https://discover.qcat.dev/peer/"+strings.TrimPrefix(pin.PeerID, "qpeer:") {
			t.Fatal("wrong discovery URL")
		}
		return got, nil
	}
	for _, bad := range []string{"", "https://example.com", pin.PeerID + "/extra", strings.ToLower(pin.PeerID), strings.TrimPrefix(pin.PeerID, "qpeer:")} {
		if _, err := discoverServer(t.Context(), bad, nil, fetch); err == nil {
			t.Fatal("accepted invalid ID")
		}
	}
	for _, bad := range [][]byte{{}, []byte("invalid"), bytes.ReplaceAll(saved, []byte(pin.PeerID), []byte(other.PeerID))} {
		if _, err := discoverServer(t.Context(), pin.PeerID, bad, fetch); err == nil {
			t.Fatal("accepted invalid pin")
		}
	}
	if requests != 0 {
		t.Fatal("lookup before validating inputs")
	}
	for _, p := range [][]byte{nil, saved} {
		found, err := discoverServer(t.Context(), pin.PeerID, p, fetch)
		if err != nil || found.PeerID != pin.PeerID || found.Name != got.Name || found.Address != tailcat.NodeAddress(info.ServerPublic.NodePublic).String() {
			t.Fatal("valid signed server rejected", err)
		}
	}
	checkRejected := func() {
		t.Helper()
		if _, err := discoverServer(t.Context(), pin.PeerID, saved, fetch); err == nil {
			t.Fatal("shared a different server")
		}
	}
	rotated := info
	rotated.ServerPublic = tailcat.NodePublic{NodePublic: key.NewNode().Public()}
	got.Endpoint = rotated.Addr()
	checkRejected()
	rotated = info
	rotated.ServerDiscoPublic = tailcat.DiscoPublicForNode(key.NewNode())
	got.Endpoint = rotated.Addr()
	checkRejected()
	got = other
	checkRejected()
	if _, err := discoverServer(t.Context(), pin.PeerID, nil, fetch); err == nil {
		t.Fatal("wrong peer imported")
	}
	_, err = discoverServer(t.Context(), pin.PeerID, nil, func(ctx context.Context, url string) (config.Peer, error) {
		return config.Peer{}, errors.New(url)
	})
	if err == nil || strings.Contains(err.Error(), strings.TrimPrefix(pin.PeerID, "qpeer:")) {
		t.Fatal("leaked URL or ignored failure")
	}
}
