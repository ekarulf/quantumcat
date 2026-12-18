package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	qconfig "github.com/ekarulf/quantumcat/internal/config"
)

func TestRegistryCachePath(t *testing.T) {
	peer, _ := relayExport()
	for _, tc := range []struct {
		name, config, regions, token string
	}{
		{"separate", "relay.yaml", "regions.json", "token"},
		{"config", "registry.json", "regions.json", "token"},
		{"map", "relay.yaml", "registry.json", "token"},
		{"token", "relay.yaml", "regions.json", "registry.json"},
		{"alias", "relay.yaml", "regions.json", "token"},
		{"mesh", "relay.yaml", "regions.json", "token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := qconfig.WriteNew(filepath.Join(dir, "peers", "pin.qpeer"), peer); err != nil {
				t.Fatal(err)
			}
			// Write a digits-only token with the private ACL on Windows.
			token := filepath.Join(dir, tc.token)
			if err := qconfig.WriteNew(token, json.Number(strings.Repeat("1", 64))); err != nil {
				t.Fatal(err)
			}
			regions := []byte(`{"Regions":{"1":{"RegionID":1,"Nodes":[{"RegionID":1,"HostName":"relay.example.test"}]}}}`)
			if err := os.WriteFile(filepath.Join(dir, tc.regions), regions, 0600); err != nil {
				t.Fatal(err)
			}
			cache := filepath.Join(dir, "registry.json")
			if tc.name == "alias" {
				if err := os.Link(token, cache); err != nil {
					t.Skipf("hard links unavailable: %v", err)
				}
			}
			configPath := filepath.Join(dir, tc.config)
			base := fmt.Sprintf("hostname: relay.example.test\nstate_dir: .\nservers: [%s]\nderp_map: %s\n", peer.PeerID, tc.regions)
			cfg := base + "registry_url: https://registry.example.test/feed\nregistry_token_file: " + tc.token + "\n"
			if tc.name == "mesh" {
				if err := qconfig.WriteNew(cache, json.Number(strings.Repeat("2", 64))); err != nil {
					t.Fatal(err)
				}
				cfg += "mesh_peers: [second.example.test]\nmesh_psk_file: registry.json\n"
			}
			if err := os.WriteFile(configPath, []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := loadConfig(configPath)
			if tc.name == "separate" {
				if err != nil {
					t.Fatal(err)
				}
				if _, err := os.Lstat(cache); !os.IsNotExist(err) {
					t.Fatalf("config check created a registry cache: %v", err)
				}
				if err := os.WriteFile(cache, []byte("existing cache"), 0600); err != nil {
					t.Fatal(err)
				}
				if _, err := loadConfig(configPath); err != nil {
					t.Fatal(err)
				}
				if data, err := os.ReadFile(cache); err != nil || string(data) != "existing cache" {
					t.Fatalf("config check changed a preexisting cache: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "registry cache conflicts") {
				t.Fatalf("expected registry cache conflict, got %v", err)
			}
			if err := os.WriteFile(configPath, []byte(base), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfig(configPath); err != nil {
				t.Fatalf("static configuration must not reserve a cache path: %v", err)
			}
		})
	}
}
