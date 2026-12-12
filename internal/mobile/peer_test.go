package mobile

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func testPeer(t *testing.T) (config.Peer, tailcat.ConnInfo) {
	t.Helper()
	_, public := testIdentity(t)
	node := key.NewNode()
	info := tailcat.ConnInfo{
		ServerPublic:      tailcat.NodePublic{NodePublic: node.Public()},
		ServerDiscoPublic: tailcat.DiscoPublicForNode(node),
		RegionID:          1,
	}
	return config.Peer{Version: config.PeerVersion, Name: "home", PeerID: protocol.ID(public).String(),
		PublicKey: public, Endpoint: info.Addr()}, info
}

func TestLocalDescriptor(t *testing.T) {
	_, public := testIdentity(t)
	local, err := Local(public)
	check(t, err)
	var p config.Peer
	check(t, json.Unmarshal(local.Descriptor, &p))
	check(t, p.Validate())
	if !bytes.Equal(p.PublicKey, public) || p.PeerID != local.PeerID || p.Name != local.Name ||
		p.Endpoint != "" || local.Address != "" {
		t.Fatal("client descriptor does not match the phone identity")
	}
	if _, err := Local(public[:len(public)-1]); err == nil {
		t.Fatal("accepted a truncated identity")
	}
	if _, err := ParseServer(local.Descriptor); err == nil {
		t.Fatal("accepted an endpoint-free descriptor for the server")
	}
}

func TestParseServer(t *testing.T) {
	p, info := testPeer(t)
	canonical, err := json.Marshal(p)
	check(t, err)
	data, err := json.MarshalIndent(p, "", "  ")
	check(t, err)
	server, err := ParseServer(data)
	check(t, err)
	if server.Name != p.Name || server.PeerID != p.PeerID || !bytes.Equal(server.Descriptor, canonical) ||
		server.Address != tailcat.NodeAddress(info.ServerPublic.NodePublic).String() {
		t.Fatal("canonical descriptor, server identity, or address changed on import")
	}

	p.PeerID = protocol.ID([]byte("another key")).String()
	mismatch, err := json.Marshal(p)
	check(t, err)
	p.PeerID = server.PeerID
	info.PresharedKey[0] = 1
	p.Endpoint = info.Addr()
	bearer, err := json.Marshal(p)
	check(t, err)
	for name, invalid := range map[string][]byte{
		"peer ID mismatch": mismatch,
		"bearer PSK":       bearer,
		"trailing value":   append(bytes.Clone(data), []byte(" {}")...),
		"unknown field":    append([]byte(`{"Private":"private",`), data[1:]...),
		"oversized":        append(bytes.Repeat([]byte(" "), config.MaxFile), data...),
	} {
		if _, err := ParseServer(invalid); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

func TestRejectInvalidRelay(t *testing.T) {
	p, ci := testPeer(t)
	ci.RegionID = 0
	for name, regions := range map[string][]*tailcfg.DERPRegion{
		"missing": nil,
		"empty":   {{RegionID: 1}},
		"insecure": {{RegionID: 1, Nodes: []*tailcfg.DERPNode{
			{HostName: "relay.example", InsecureForTests: true},
		}}},
	} {
		ci.Region = regions
		p.Endpoint = ci.Addr()
		data, err := json.Marshal(p)
		check(t, err)
		if _, err := ParseServer(data); err == nil {
			t.Errorf("accepted %s relay", name)
		}
	}
}

func TestSessionPinsBothIdentities(t *testing.T) {
	id, public := testIdentity(t)
	localID := protocol.ID(public).String()
	server, _ := testPeer(t)
	path := filepath.Join(t.TempDir(), "server.qpeer")
	check(t, config.WriteNew(path, server))
	for _, ids := range [][2]string{{localID, localID}, {server.PeerID, server.PeerID}} {
		if _, err := New(id, software.NewKEM, path, ids[0], ids[1]); !errors.Is(err, errTrust) {
			t.Fatalf("mismatched VPN profile identities: %v", err)
		}
	}
	s, err := New(id, software.NewKEM, path, server.PeerID, localID)
	check(t, err)
	defer s.Close()

	// Simulate an endpoint replacement between loading the profile and
	// sending the first hello. The pairing's ML-DSA identity is unchanged.
	_, changed := testPeer(t)
	server.Endpoint = changed.Addr()
	data, err := json.Marshal(server)
	check(t, err)
	check(t, os.WriteFile(path, data, 0600))
	_, err = s.client.Bootstrap(t.Context(), func([]byte) error {
		t.Fatal("sent bootstrap data after pairing replacement")
		return nil
	}, nil)
	if !errors.Is(err, errTrust) || s.Status() != "Disconnected" {
		t.Fatalf("expected trust failure and disconnect, got %v, %s", err, s.Status())
	}
	if s.Start() == nil {
		t.Fatal("restarted a cancelled session")
	}
}
