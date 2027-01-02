package config

import (
	"crypto/mldsa"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestRelayPairingAndFileImport(t *testing.T) {
	node := key.NewNode()
	info := tailcat.ConnInfo{
		ServerPublic:      tailcat.NodePublic{NodePublic: node.Public()},
		ServerDiscoPublic: tailcat.DiscoPublicForNode(node),
		Region: []*tailcfg.DERPRegion{{RegionID: 903, Nodes: []*tailcfg.DERPNode{
			{RegionID: 903, HostName: "relay.example.org"},
		}}},
	}
	pub := make([]byte, mldsa.MLDSA87PublicKeySize)
	p := Peer{Version: PeerVersion, Name: "test", PeerID: protocol.ID(pub).String(), PublicKey: pub, Endpoint: info.Addr(),
		Relay: &RelayMap{Network: "qcat", Region: 903, Fetched: time.Now().Unix()}}
	s := Store{Dir: t.TempDir()}
	if err := s.AddPeer("alias", func() (Peer, error) { return p, nil }); err != nil {
		t.Fatal(err)
	}
	saved, err := s.Peer("alias")
	if err != nil || saved.Relay == nil || *saved.Relay != *p.Relay || saved.Name != "alias" || saved.Endpoint != p.Endpoint {
		t.Fatal("discovery pairing did not round trip", err)
	}
	// Even a raw copy of the pin must not enroll a file import in refresh.
	dest := Store{Dir: t.TempDir()}
	if err := dest.Add("imported", filepath.Join(s.Dir, "peers", "alias.qpeer")); err != nil {
		t.Fatal(err)
	}
	imported, err := dest.Peer("imported")
	if err != nil || imported.Relay != nil || imported.Endpoint != p.Endpoint || imported.PeerID != p.PeerID {
		t.Fatal("file import changed keys, lost nodes or retained refresh policy", err)
	}
	for _, bad := range []RelayMap{
		{Network: "custom", Region: 903, Fetched: 1},
		{Network: "tailcat", Origin: "https://other.example.org", Region: 903, Fetched: 1},
		{Network: "qcat", Region: 0, Fetched: 1},
		{Network: "qcat", Region: 903},
	} {
		saved.Relay = &bad
		if saved.Validate() == nil {
			t.Fatal("accepted invalid relay reference")
		}
	}
}

func TestOnlyPeerJSONIgnoresUnknownFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.qpeer")
	write := func(data string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"Version":1,"Name":"test","Future":{"capabilities":[1,2]}}`)
	var p Peer
	if err := Read(path, &p, false); err != nil || p.Name != "test" || p.Relay != nil {
		t.Fatal("unexpected error reading optional metadata", err)
	}
	if err := Read(path, new(IdentityFile), false); err == nil {
		t.Fatal("relaxed the private identity parser")
	}
	for _, data := range []string{`{"Node":null}`, `{"private":"secret"}`, `{"Relay":123}`, `{"Version":"1"}`, `{} {}`} {
		write(data)
		if err := Read(path, &p, false); err == nil {
			t.Fatal("accepted private material, a malformed known field or trailing JSON")
		}
	}
	if err := json.Unmarshal([]byte(`{"Version":2,"Future":true}`), &p); err != nil || p.Validate() == nil {
		t.Fatal("unknown peer version bypassed validation")
	}
}
