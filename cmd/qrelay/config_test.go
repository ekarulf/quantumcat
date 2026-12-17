package main

import (
	"crypto/mldsa"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	qconfig "github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/types/key"
)

func relayExport() (qconfig.Peer, tailcat.ConnInfo) {
	pub := make([]byte, mldsa.MLDSA87PublicKeySize)
	rand.Read(pub)
	node := key.NewNode()
	addr := tailcat.ConnInfo{
		ServerPublic:      tailcat.NodePublic{NodePublic: node.Public()},
		ServerDiscoPublic: tailcat.DiscoPublicForNode(node),
		RegionID:          1,
	}
	return qconfig.Peer{
		Version: qconfig.PeerVersion, Name: "server", PeerID: protocol.ID(pub).String(),
		PublicKey: pub, Endpoint: addr.Addr(),
	}, addr
}

func writeRelayConfig(t *testing.T, dir, yaml string) string {
	t.Helper()
	path := filepath.Join(dir, "relay.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadConfig(t *testing.T) {
	dir := t.TempDir()
	server, addr := relayExport()
	other, _ := relayExport()
	for name, peer := range map[string]qconfig.Peer{"selected": server, "ignored": other} {
		if err := qconfig.WriteNew(filepath.Join(dir, "peers", name+".qpeer"), peer); err != nil {
			t.Fatal(err)
		}
	}
	path := writeRelayConfig(t, dir, "hostname: relay.example.test\nstate_dir: data\nservers:\n  - "+server.PeerID+" # test host\n")
	cfg, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Hostname != "relay.example.test" || cfg.Listen != ":443" || cfg.STUN != ":3478" ||
		cfg.StateDir != filepath.Join(dir, "data") || cfg.PeersDir != filepath.Join(dir, "peers") {
		t.Fatalf("invalid defaults or paths: %+v", cfg)
	}
	if len(cfg.Nodes) != 1 || cfg.Nodes[addr.ServerPublic.NodePublic] != server.PeerID {
		t.Fatalf("allowed nodes = %v", cfg.Nodes)
	}

	if err := os.Rename(filepath.Join(dir, "peers"), filepath.Join(dir, "exports")); err != nil {
		t.Fatal(err)
	}
	path = writeRelayConfig(t, dir, fmt.Sprintf("hostname: relay.example.test\nlisten: '[::1]:8443'\nstun: 127.0.0.1:3479\nstate_dir: '%s'\npeers_dir: exports\nservers: [%s, %s]\n", dir, server.PeerID, other.PeerID))
	cfg, err = loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Listen != "[::1]:8443" || cfg.STUN != "127.0.0.1:3479" || cfg.StateDir != dir ||
		cfg.PeersDir != filepath.Join(dir, "exports") || len(cfg.Nodes) != 2 {
		t.Fatalf("custom configuration: %+v", cfg)
	}
}

func TestLoadConfigRejectsInvalidYAML(t *testing.T) {
	dir := t.TempDir()
	p, _ := relayExport()
	if err := qconfig.WriteNew(filepath.Join(dir, "peers", "valid.qpeer"), p); err != nil {
		t.Fatal(err)
	}
	base := "hostname: relay.example.test\nstate_dir: state\n"
	good := base + "servers: [" + p.PeerID + "]\n"
	for name, input := range map[string]string{
		"empty":              "",
		"not mapping":        "[]",
		"unknown":            good + "unexpected: true",
		"injected nodes":     good + "nodes: {}",
		"duplicate field":    good + "hostname: relay.example.test",
		"multiple documents": good + "---\n{}",
		"trailing malformed": good + "---\n[",
		"too large":          good + "#" + strings.Repeat("x", qconfig.MaxFile),
		"bad hostname":       strings.ReplaceAll(good, "relay.example.test", "https://relay.example.test"),
		"missing state":      strings.ReplaceAll(good, "state_dir: state\n", ""),
		"wrong type":         strings.ReplaceAll(good, "state_dir: state", "state_dir: 123"),
		"invalid port":       good + "listen: ':65536'",
		"absent port":        good + "stun: '::1'",
		"null address":       good + "listen: null",
		"missing servers":    base,
		"empty servers":      base + "servers: []",
		"scalar servers":     base + "servers: " + p.PeerID,
		"missing prefix":     strings.ReplaceAll(good, "qpeer:", ""),
		"malformed ID":       base + "servers: [qpeer:bad]",
		"duplicate ID":       base + "servers: [" + p.PeerID + ", " + p.PeerID + "]",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := loadConfig(writeRelayConfig(t, dir, input)); err == nil {
				t.Fatal("invalid configuration accepted")
			}
		})
	}
}

func TestLoadConfigRejectsInvalidExports(t *testing.T) {
	p, info := relayExport()
	other, _ := relayExport()
	base := "hostname: relay.example.test\nstate_dir: data\nservers:\n  - " + p.PeerID + "\n"
	wrongKey, noEndpoint, psk := p, p, p
	wrongKey.PublicKey = other.PublicKey
	noEndpoint.Endpoint = ""
	info.PresharedKey[0] = 1
	psk.Endpoint = info.Addr()
	shared := other
	shared.Endpoint = p.Endpoint
	for _, tc := range []struct {
		name  string
		yaml  string
		peers []qconfig.Peer
		want  string
	}{
		{"missing", base, []qconfig.Peer{other}, "missing .qpeer"},
		{"mismatch", base, []qconfig.Peer{wrongKey}, "mismatch"},
		{"no endpoint", base, []qconfig.Peer{noEndpoint}, "missing endpoint"},
		{"secret", base, []qconfig.Peer{psk}, "PSK"},
		{"duplicate", base, []qconfig.Peer{p, p}, "duplicate export"},
		{"ambiguous", base + "  - " + other.PeerID + "\n", []qconfig.Peer{p, shared}, "ambiguous"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for i, export := range tc.peers {
				if err := qconfig.WriteNew(filepath.Join(dir, "peers", fmt.Sprintf("%d.qpeer", i)), export); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := loadConfig(writeRelayConfig(t, dir, tc.yaml)); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want error containing %q", err, tc.want)
			}
		})
	}
}

func TestLoadConfigRejectsWritableAuthorization(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions")
	}
	dir := t.TempDir()
	p, _ := relayExport()
	peer := filepath.Join(dir, "peers", "node.qpeer")
	if err := qconfig.WriteNew(peer, p); err != nil {
		t.Fatal(err)
	}
	path := writeRelayConfig(t, dir, "hostname: relay.example.test\nstate_dir: state\nservers: ["+p.PeerID+"]")
	for _, file := range []string{path, peer} {
		if err := os.Chmod(file, 0660); err != nil {
			t.Fatal(err)
		}
		if _, err := loadConfig(path); err == nil {
			t.Fatalf("accepted writable file %s", file)
		}
		if err := os.Chmod(file, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
