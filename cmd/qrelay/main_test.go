package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"tailscale.com/types/key"
)

func TestRelayKeySurvivesRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	k, err := relayKey(dir)
	if err != nil || k.IsZero() {
		t.Fatalf("create key: %v", err)
	}
	again, err := relayKey(dir)
	if err != nil || again.Public() != k.Public() {
		t.Fatalf("load existing key: %v", err)
	}
	path := filepath.Join(dir, "derper.key")
	if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := relayKey(dir); err == nil {
		t.Fatal("accepted a missing private key")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "{}" {
		t.Fatal("replaced an invalid key")
	}
}

func TestEmptyPolicyFailsClosed(t *testing.T) {
	if err := serve(context.Background(), &config{}); err == nil {
		t.Fatal("served with an empty policy")
	}
	k := key.NewNode().Public()
	if newPolicy(nil).allow(k, k, 1) {
		t.Fatal("accepted unknown sender to itself")
	}
}
