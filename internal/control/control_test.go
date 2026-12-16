package control

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
)

func controlTestDir(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return t.TempDir()
	}
	// Keep Unix socket paths short on systems where the temp root is long.
	dir, err := os.MkdirTemp("/tmp", "qcat-control-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func TestStatusAndShutdown(t *testing.T) {
	dir := controlTestDir(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	close, err := StartPeer(ctx, dir, "up-test", "test", func() any { return map[string]string{"state": "ready"} }, cancel)
	if err != nil {
		t.Fatal(err)
	}
	defer close()
	status, err := Query(dir, "test", "status")
	if err != nil || len(status) != 1 {
		t.Fatalf("status: %v %v", status, err)
	}
	if _, err = Query(dir, "test", "stop"); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("shutdown did not cancel process")
	}
}

func TestStatusAtServerCapacity(t *testing.T) {
	dir := controlTestDir(t)
	peers := make(map[string]*ipnstate.PeerStatus, 4096)
	peer := &ipnstate.PeerStatus{CurAddr: "[2001:db8::1]:12345", Active: true, InEngine: true, InMagicSock: true}
	for i := range 4096 {
		peers[fmt.Sprintf("nodekey:%064x", i)] = peer
	}
	close, err := Start(t.Context(), dir, "serve", func() any { return map[string]any{"Peer": peers} }, func() {})
	if err != nil {
		t.Fatal(err)
	}
	defer close()
	status, err := Query(dir, "serve", "status")
	if err != nil {
		t.Fatal(err)
	}
	var got struct{ Peer map[string]json.RawMessage }
	if err := json.Unmarshal(status["serve"], &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Peer) != len(peers) {
		t.Fatalf("received %d peers, want %d", len(got.Peer), len(peers))
	}
}

func TestResponseLimit(t *testing.T) {
	if b, err := readResponse(strings.NewReader("{}"), 2); err != nil || string(b) != "{}" {
		t.Fatalf("exact limit: %q %v", b, err)
	}
	// A valid JSON prefix must not conceal the rest of a larger message.
	if b, err := readResponse(strings.NewReader("{}{}"), 2); err == nil || b != nil {
		t.Fatalf("oversized response: %q %v", b, err)
	}
}

func TestShutdownMatchesExplicitPeer(t *testing.T) {
	dir := controlTestDir(t)
	type runtime struct {
		name, peer string
		stopped    atomic.Bool
	}
	runtimes := []*runtime{
		{name: "forward-mini", peer: "mini"},
		{name: "forward-udp-60001-mini", peer: "mini"},
		{name: "forward-home-mini", peer: "home-mini"},
		{name: "forward-udp-60001-home-mini", peer: "home-mini"},
		{name: "serve"},
		{name: "forward-serve", peer: "serve"},
	}
	for _, rt := range runtimes {
		close, err := StartPeer(context.Background(), dir, rt.name, rt.peer, func() any { return "ready" }, func() { rt.stopped.Store(true) })
		if err != nil {
			t.Fatal(err)
		}
		defer close()
	}
	result, err := Query(dir, "mini", "stop")
	if err != nil || len(result) != 2 {
		t.Fatalf("mini: %v %v", result, err)
	}
	result, err = Query(dir, "serve", "stop")
	if err != nil || len(result) != 1 {
		t.Fatalf("serve: %v %v", result, err)
	}
	// Responses arrive after stop is invoked and the server closes the socket.
	for _, rt := range runtimes {
		want := rt.peer == "mini" || rt.name == "serve"
		if rt.stopped.Load() != want {
			t.Errorf("%s stopped=%v, want %v", rt.name, rt.stopped.Load(), want)
		}
	}
}
