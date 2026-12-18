package main

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	qconfig "github.com/ekarulf/quantumcat/internal/config"
)

func TestLoadMeshConfig(t *testing.T) {
	dir := t.TempDir()
	peer, _ := relayExport()
	if err := qconfig.WriteNew(filepath.Join(dir, "peers", "server.qpeer"), peer); err != nil {
		t.Fatal(err)
	}
	base := "hostname: local.example.test\nstate_dir: state\nservers: [" + peer.PeerID + "]\n"
	load := func(opts string) (*config, error) {
		return loadConfig(writeRelayConfig(t, dir, base+opts))
	}
	cfg, err := load("")
	if err != nil || cfg.MeshKey != "" || len(cfg.MeshPeers) != 0 {
		t.Fatalf("mesh must default to disabled, got error %v", err)
	}
	psk := strings.Repeat("AB09", 16)
	file := filepath.Join(dir, "mesh.psk")
	if err := os.WriteFile(file, []byte(psk+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	const peers = "mesh_peers: [REMOTE.example.test:443, other.example.test:8443]\n"
	const keyFile = "mesh_psk_file: mesh.psk\n"
	const dm = `{"Regions":{"901":{"RegionID":901,"Nodes":[{"RegionID":901,"HostName":"local.example.test"}]}}}`
	if err := os.WriteFile(filepath.Join(dir, "map.json"), []byte(dm), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"mesh.psk", file} {
		cfg, err = load(peers + "mesh_psk_file: '" + path + "'\nderp_map: map.json\n")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.MeshKey != psk || !slices.Equal(cfg.MeshPeers, []string{"remote.example.test", "other.example.test:8443"}) {
			t.Fatal("mesh configuration lost or misparsed")
		}
		if bytes.Contains(cfg.publicMap, []byte(psk)) || bytes.Contains(cfg.publicMap, []byte("remote.example.test")) {
			t.Fatal("private mesh configuration leaked into public map")
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "registry.token"), []byte(strings.ToLower(psk)), 0600); err != nil {
		t.Fatal(err)
	}
	for name, opts := range map[string]string{
		"shared secret":     peers + keyFile + "registry_url: https://registry.example.test/servers.json\nregistry_token_file: registry.token\n",
		"missing key":       peers,
		"missing peers":     keyFile,
		"missing file":      peers + "mesh_psk_file: missing",
		"empty field":       "mesh_psk_file: ''",
		"wrong type":        peers + "mesh_psk_file: 123",
		"inline key":        peers + "mesh_psk: " + psk,
		"key as path":       peers + "mesh_psk_file: " + psk,
		"duplicate field":   keyFile + peers + peers,
		"empty peers":       "mesh_peers: []",
		"scalar peers":      keyFile + "mesh_peers: remote.example.test",
		"numeric peer":      keyFile + "mesh_peers: [123]",
		"empty peer":        keyFile + "mesh_peers: ['']",
		"IP":                keyFile + "mesh_peers: [127.0.0.1]",
		"IPv6":              keyFile + "mesh_peers: ['[::1]:443']",
		"empty port":        keyFile + "mesh_peers: ['remote.example.test:']",
		"zero port":         keyFile + "mesh_peers: [remote.example.test:0]",
		"high port":         keyFile + "mesh_peers: [remote.example.test:65536]",
		"self":              keyFile + "mesh_peers: [LOCAL.example.test:443]",
		"URL":               keyFile + "mesh_peers: [https://remote.example.test]",
		"user info":         keyFile + "mesh_peers: [user@remote.example.test]",
		"path":              keyFile + "mesh_peers: [remote.example.test/derp]",
		"duplicate default": keyFile + "mesh_peers: [remote.example.test:443, REMOTE.example.test]",
		"duplicate port":    keyFile + "mesh_peers: [remote.example.test:08443, remote.example.test:8443]",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := load(opts); err == nil || strings.Contains(err.Error(), psk) {
				t.Fatal("invalid mesh configuration must fail without exposing the key")
			}
		})
	}
}

func TestMeshPSK(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mesh.psk")
	psk := strings.Repeat("ab", 32)
	for _, suffix := range []string{"", "\n", "\r\n"} {
		if err := os.WriteFile(path, []byte(psk+suffix), 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := readMeshPSK(path); err != nil || got != psk {
			t.Fatalf("valid mesh key rejected: %v", err)
		}
	}
	for _, contents := range []string{"", psk[:63], strings.Repeat("0", 64), psk[:63] + "!", " " + psk, psk + " ", psk + "\n\n", psk + "\n\r\nextra", psk + "\r\nextra"} {
		if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readMeshPSK(path); err == nil || strings.Contains(err.Error(), psk[:32]) {
			t.Fatal("invalid mesh key must fail without disclosing key material")
		}
	}
}

func TestMeshPSKPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "mesh.psk")
	if err := os.WriteFile(path, []byte(strings.Repeat("ab", 32)), 0400); err != nil {
		t.Fatal(err)
	}
	if _, err := readMeshPSK(path); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readMeshPSK(link); err == nil {
		t.Fatal("accepted symlink")
	}
	for _, mode := range []os.FileMode{0644, 0640, 0604, 0700, 0660} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := readMeshPSK(path); err == nil {
			t.Fatalf("accepted key with permissions %o", mode)
		}
	}
	if err := os.Chmod(path, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0770); err != nil {
		t.Fatal(err)
	}
	if _, err := readMeshPSK(path); err == nil {
		t.Fatal("accepted key within a group-writable directory")
	}
}
