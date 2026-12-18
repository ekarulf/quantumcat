package main

import (
	"bytes"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	qconfig "github.com/ekarulf/quantumcat/internal/config"
	"tailscale.com/types/key"
)

func TestRegistryRejectsInlineToken(t *testing.T) {
	token := strings.Repeat("ab", 32)
	cfg := config{RegistryURL: "https://registry.example.test/feed", RegistryTokenFile: token}
	if err := cfg.loadRegistry(filepath.Join(t.TempDir(), "qrelay.yaml")); err == nil || strings.Contains(err.Error(), token) {
		t.Fatal("inline registry token was accepted or exposed in the error")
	}
}

func TestRegistryConfig(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix mode and ownership checks")
	}
	dir := t.TempDir()
	peer, _ := relayExport()
	if err := qconfig.WriteNew(filepath.Join(dir, "peers", "pin.qpeer"), peer); err != nil {
		t.Fatal(err)
	}
	base := "hostname: relay.example.test\nstate_dir: state\nservers: [" + peer.PeerID + "]\n"
	tokenPath := filepath.Join(dir, "token")
	token := strings.Repeat("ab", 32)
	writeToken := func(body string) {
		t.Helper()
		if err := os.WriteFile(tokenPath, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	load := func(extra string) (*config, error) {
		t.Helper()
		return loadConfig(writeRelayConfig(t, dir, base+extra))
	}
	const loc = "registry_url: https://registry.example.test/feed\n"
	const cred = "registry_token_file: token\n"
	for _, v := range []string{token, token + "\n"} {
		writeToken(v)
		cfg, err := load(loc + cred)
		if err != nil || cfg.RegistryTokenFile != tokenPath || cfg.registryToken != token {
			t.Fatalf("valid config: %v", err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "state")); !os.IsNotExist(err) {
		t.Fatal("config check wrote state")
	}
	for _, bad := range []string{loc, cred, "registry_url: ''\n", loc + cred + loc,
		"registry_url: http://registry.example.test/feed\n" + cred,
		"registry_url: https://registry.example.test/feed?token=bad\n" + cred,
		"registry_url: https://name:pass@registry.example.test/\n" + cred,
		"registry_url: https://registry.example.test/#bad\n" + cred,
		"registry_url: https://127.0.0.1/\n" + cred,
		"registry_url: https:///feed\n" + cred,
		"registry_url: https://registry.example.test:99999/feed\n" + cred,
	} {
		if _, err := load(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, bad := range []string{strings.ToUpper(token), token + "\n\n", token + "x", " ", strings.Repeat("z", 64)} {
		writeToken(bad)
		if _, err := load(loc + cred); err == nil {
			t.Error("accepted malformed credential")
		}
	}
	writeToken(token)
	if err := os.Chmod(tokenPath, 0640); err != nil {
		t.Fatal(err)
	}
	if _, err := load(loc + cred); err == nil {
		t.Error("accepted group-readable token")
	}
	if err := os.Chmod(tokenPath, 0400); err != nil {
		t.Fatal(err)
	}
	if _, err := load(loc + cred); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(tokenPath, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := load(loc + "registry_token_file: link\n"); err == nil {
		t.Error("accepted symlink")
	}
}

// Coordinate an actual HTTPS server without reading mutable request/test state
// from the listener goroutine.
type registryResponse struct {
	status                  int
	etag, body, ifNoneMatch string
}

func registryFixture(t *testing.T) (*registry, chan<- registryResponse, key.NodePublic) {
	t.Helper()
	queue := make(chan registryResponse, 1)
	token := strings.Repeat("ab", 32)
	host := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path != "/feed" {
			t.Error("followed a redirect")
			w.WriteHeader(403)
			return
		}
		if req.Header.Get("Authorization") != "Bearer "+token || req.Method != http.MethodGet ||
			req.Header.Get("Accept-Encoding") != "identity" {
			t.Error("wrong credentials, method or representation")
		}
		select {
		case next := <-queue:
			if got := req.Header.Get("If-None-Match"); got != next.ifNoneMatch {
				t.Errorf("If-None-Match = %q, want %q", got, next.ifNoneMatch)
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			if next.etag != "" {
				w.Header().Set("ETag", next.etag)
			}
			if next.status == 302 {
				w.Header().Set("Location", "/redirected")
			}
			w.WriteHeader(next.status)
			io.WriteString(w, next.body)
		default:
			t.Error("unexpected retry")
			w.WriteHeader(400)
		}
	}))
	t.Cleanup(host.Close)
	pin, addr := relayExport()
	node := addr.ServerPublic.NodePublic
	cfg := &config{StateDir: t.TempDir(), RegistryURL: host.URL + "/feed", registryToken: token, Nodes: map[key.NodePublic]string{node: pin.PeerID}}
	r := newRegistry(cfg, newPolicy(cfg.Nodes))
	r.client.Transport = host.Client().Transport
	return r, queue, node
}

func testRegistration() registration {
	p, a := relayExport()
	return registration{p.PeerID, a.ServerPublic.NodePublic}
}

func registryBody(t *testing.T, rev uint64, entries ...registration) string {
	t.Helper()
	if entries == nil {
		entries = []registration{}
	}
	b, err := json.Marshal(snapshot{1, rev, entries})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRegistryLiveRefresh(t *testing.T) {
	r, queue, pin := registryFixture(t)
	now := time.Now()
	ctx := t.Context()
	client := key.NewNode().Public()
	peer := testRegistration()
	const v1 = `"v1"`
	const v2 = `"v2"`
	feed := registryBody(t, 1, peer)
	queue <- registryResponse{200, v1, feed, ""}
	if err := r.refresh(ctx, now); err != nil {
		t.Fatal(err)
	}
	if !r.policy.allow(peer.Node, client, 1) || !r.policy.allow(client, peer.Node, 2) || !r.policy.allow(pin, client, 3) {
		t.Fatal("missing initial grants")
	}
	state, err := os.Stat(r.path)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(r.path)
	if err != nil || bytes.Contains(b, []byte(r.cfg.registryToken)) {
		t.Fatal("insecure cache")
	}
	before := r.policy.registry.Load()
	queue <- registryResponse{304, v1, "", v1}
	if err := r.refresh(ctx, now.Add(23*time.Hour)); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(r.path)
	renewed := r.policy.registry.Load()
	if err != nil || !os.SameFile(state, after) || !state.ModTime().Equal(after.ModTime()) ||
		renewed == nil || !maps.Equal(before.nodes, renewed.nodes) || !renewed.expires.Equal(now.Add(23*time.Hour+registryLifetime)) {
		t.Fatal("304 should only renew the in-memory deadline")
	}
	r.expire(now.Add(25 * time.Hour))
	if !r.policy.allow(peer.Node, client, 4) {
		t.Fatal("304 failed to confirm freshness")
	}
	again := newRegistry(r.cfg, newPolicy(r.cfg.Nodes))
	again.client = r.client
	if err := again.restore(now.Add(time.Hour)); err != nil || !again.policy.allow(client, peer.Node, 10) {
		t.Fatalf("restart: %v", err)
	}
	queue <- registryResponse{304, "", "", v1}
	if err := again.refresh(ctx, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	queue <- registryResponse{200, v2, registryBody(t, 2), v1}
	if err := r.refresh(ctx, now.Add(26*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if r.policy.allow(peer.Node, client, 1) || r.policy.allow(client, peer.Node, 1) || !r.policy.allow(pin, client, 5) {
		t.Fatal("empty snapshot must revoke only registry grants")
	}
	if u := &r.policy.registered; u.in.Load() != 2 || u.out.Load() != 5 {
		t.Fatal("lost dynamic usage")
	}
	if r.policy.servers[pin].out.Load() != 8 {
		t.Fatal("lost static usage")
	}
}

func TestRegistryRejectsUnsafeUpdates(t *testing.T) {
	r, queue, pin := registryFixture(t)
	ctx := t.Context()
	client := key.NewNode().Public()
	now := time.Now()
	peer := testRegistration()
	const last = `"ok"`
	const next = `"next"`
	good := registryBody(t, 1, peer)
	queue <- registryResponse{304, last, "", ""}
	if r.refresh(ctx, now) == nil {
		t.Fatal("accepted initial 304")
	}
	queue <- registryResponse{200, last, good, ""}
	if err := r.refresh(ctx, now); err != nil {
		t.Fatal(err)
	}
	previous := r.policy.registry.Load()
	newBody := registryBody(t, 2, peer)
	bad := []string{
		"{}", "null", newBody + "{}", strings.Repeat("a", maxSnapshotSize+1),
		`{"version":1,"revision":2,"servers":null}`,
		`{"version":1,"revision":2,"revision":2,"servers":[]}`,
		`{"version":1,"revision":2,"servers":[],"extra":1}`,
		`{"version":2,"revision":2,"servers":[]}`,
		registryBody(t, 0), registryBody(t, 1),
		registryBody(t, 2, peer, peer),
		registryBody(t, 2, registration{"bad", peer.Node}),
		registryBody(t, 2, registration{peer.ID, key.NodePublic{}}),
		strings.Replace(newBody, peer.Node.String(), "nodekey:"+strings.Repeat("A", 64), 1),
	}
	for _, body := range bad {
		queue <- registryResponse{200, next, body, last}
		if err := r.refresh(ctx, now.Add(time.Hour)); err == nil {
			t.Errorf("accepted invalid feed %.80s", body)
		}
	}
	for _, resp := range []registryResponse{
		{200, "", newBody, last}, {200, "W/" + next, newBody, last}, {200, last, newBody, last},
		{302, "", "", last}, {304, next, "", last}, {503, "", "", last}, {401, "", "", last},
	} {
		queue <- resp
		if err := r.refresh(ctx, now.Add(time.Hour)); err == nil {
			t.Errorf("accepted status %d and ETag %q", resp.status, resp.etag)
		}
	}
	if previous != r.policy.registry.Load() || r.cache.ETag != last || !r.policy.registry.Load().expires.Equal(now.Add(registryLifetime)) {
		t.Fatal("failed refresh changed last-good state")
	}
	stale := newRegistry(r.cfg, newPolicy(r.cfg.Nodes))
	if stale.restore(now.Add(registryLifetime)) == nil || stale.policy.allow(client, peer.Node, 5) {
		t.Fatal("restored stale registry grant")
	}
	queue <- registryResponse{503, "", "", ""}
	if r.refresh(ctx, now.Add(registryLifetime)) == nil || r.policy.allow(client, peer.Node, 5) || !r.policy.allow(client, pin, 5) {
		t.Fatal("expired feed did not leave just the pins")
	}
	queue <- registryResponse{200, next, registryBody(t, 0), ""}
	if r.refresh(ctx, now.Add(registryLifetime)) == nil {
		t.Fatal("accepted rollback after expiry")
	}
	queue <- registryResponse{200, last, good, ""}
	if err := r.refresh(ctx, now.Add(registryLifetime)); err != nil || !r.policy.allow(client, peer.Node, 1) {
		t.Fatalf("revalidation: %v", err)
	}
}

func TestRegistryPinConflicts(t *testing.T) {
	r, _, pin := registryFixture(t)
	peer, other := testRegistration(), testRegistration()
	entries := []registration{peer, {other.ID, pin}, {r.cfg.Nodes[pin], other.Node}}
	slices.SortFunc(entries, func(a, b registration) int { return strings.Compare(a.ID, b.ID) })
	s := snapshot{1, 2, entries}
	nodes, err := r.validate(s)
	if err != nil || len(nodes) != 1 || !nodes[peer.Node] {
		t.Fatalf("conflicts: %v", err)
	}
	slices.Reverse(entries)
	if _, err := r.validate(s); err == nil {
		t.Fatal("accepted unsorted IDs")
	}
	slices.Reverse(entries)
	entries[1].Node = entries[0].Node
	if _, err := r.validate(s); err == nil {
		t.Fatal("accepted duplicate node key")
	}
}

func TestRegistryCacheIsolation(t *testing.T) {
	r, queue, pin := registryFixture(t)
	now := time.Now()
	peer, other := testRegistration(), testRegistration()
	const tag = `"initial"`
	queue <- registryResponse{200, tag, registryBody(t, 0, peer), ""}
	if err := r.refresh(t.Context(), now); err != nil {
		t.Fatal(err)
	}

	// Switching providers must never restore the old provider's grants or
	// send the old ETag to a different service.
	cfg := *r.cfg
	cfg.RegistryURL += "/different"
	switched := newRegistry(&cfg, newPolicy(cfg.Nodes))
	if switched.restore(now) == nil || switched.cache != nil || switched.policy.registry.Load() != nil {
		t.Fatal("accepted a cache for another registry")
	}
	st, err := os.Stat(r.path)
	if err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0600) {
		t.Fatalf("missing or non-private cache: %v", err)
	}
	b, err := os.ReadFile(r.path)
	if err != nil {
		t.Fatal(err)
	}
	// A truncated cache or missing initial revision cannot grant access.
	for _, broken := range [][]byte{b[:len(b)/2], bytes.Replace(b, []byte(`"revision": 0,`), nil, 1)} {
		if err := os.WriteFile(r.path, broken, 0600); err != nil {
			t.Fatal(err)
		}
		restart := newRegistry(r.cfg, newPolicy(r.cfg.Nodes))
		if restart.restore(now) == nil || restart.cache != nil || restart.policy.registry.Load() != nil {
			t.Fatal("accepted corrupt cache")
		}
	}

	// Force the final rename to fail. Never grant access from a snapshot
	// which could not be committed to the cache.
	r.path = filepath.Join(r.cfg.StateDir, "blocked")
	if err := os.Mkdir(r.path, 0700); err != nil {
		t.Fatal(err)
	}
	queue <- registryResponse{200, `"second"`, registryBody(t, 1, other), tag}
	if r.refresh(t.Context(), now.Add(time.Hour)) == nil || r.cache.ETag != tag || !r.policy.registry.Load().expires.Equal(now.Add(registryLifetime)) {
		t.Fatal("advanced cache state on failed persistence")
	}
	client := key.NewNode().Public()
	if r.policy.allow(client, other.Node, 10) || !r.policy.allow(client, peer.Node, 10) || !r.policy.allow(client, pin, 10) {
		t.Fatal("changed active policy on failed persistence")
	}
}

func TestRegistryConcurrentSwap(t *testing.T) {
	pin, a, b := key.NewNode().Public(), key.NewNode().Public(), key.NewNode().Public()
	p := newPolicy(map[key.NodePublic]string{pin: "pin"})
	expires := time.Now().Add(registryLifetime)
	first := registryGrants{map[key.NodePublic]bool{a: true}, expires}
	second := registryGrants{map[key.NodePublic]bool{b: true}, expires}
	p.registry.Store(&first)
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			for range 10000 {
				if !p.allow(a, b, 1) || !p.allow(pin, a, 1) {
					t.Error("packet observed split policy")
					return
				}
			}
		})
	}
	for range 10000 {
		p.registry.Store(&second)
		p.registry.Store(&first)
	}
	wg.Wait()
	if p.servers[pin].out.Load() != 30000 {
		t.Fatal("lost pin counters")
	}
}

type registryRoundTrip func(*http.Request) (*http.Response, error)

func (f registryRoundTrip) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestRegistryExpiryDuringRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pin, peer, client := key.NewNode().Public(), key.NewNode().Public(), key.NewNode().Public()
		cfg := &config{RegistryURL: "https://registry.example.test/feed", Nodes: map[key.NodePublic]string{pin: "local"}}
		r := newRegistry(cfg, newPolicy(cfg.Nodes))
		start := time.Now()
		s := snapshot{Version: 1, Servers: []registration{{Node: peer}}}
		r.install(&registryCache{Fetched: start, Snapshot: s, ETag: `"v1"`}, map[key.NodePublic]bool{peer: true})
		time.Sleep(registryLifetime - time.Second)
		if !r.policy.allow(peer, client, 1) {
			t.Fatal("registry expired too early")
		}
		r.client.Transport = registryRoundTrip(func(req *http.Request) (*http.Response, error) {
			time.Sleep(time.Second)
			// The refresh loop is still inside Client.Do at the deadline.
			if r.policy.allow(client, peer, 1) || r.policy.allow(peer, client, 1) {
				t.Error("expired registry grant active while refreshing")
			}
			if r.policy.allowForward(client, peer, 1) || r.policy.allowForward(peer, client, 1) {
				t.Error("receiving mesh relay accepted an expired grant")
			}
			if !r.policy.allow(client, pin, 1) || !r.policy.allowForward(pin, client, 1) {
				t.Error("expiry disabled local pins")
			}
			return &http.Response{StatusCode: http.StatusNotModified, Body: http.NoBody}, nil
		})
		if err := r.refresh(t.Context(), time.Now()); err == nil || r.policy.allow(peer, client, 1) {
			t.Fatal("late 304 revived an expired grant without a fresh snapshot")
		}
	})
}

func TestRegistryFullResponseRefreshesDisk(t *testing.T) {
	r, queue, _ := registryFixture(t)
	now := time.Now()
	peer := testRegistration()
	const tag = `"unchanged"`
	body := registryBody(t, 1, peer)
	queue <- registryResponse{200, tag, body, ""}
	if err := r.refresh(t.Context(), now); err != nil {
		t.Fatal(err)
	}
	// An endpoint may return the full representation instead of a 304.
	queue <- registryResponse{200, tag, body, tag}
	if err := r.refresh(t.Context(), now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	restart := newRegistry(r.cfg, newPolicy(r.cfg.Nodes))
	if err := restart.restore(now.Add(registryLifetime)); err != nil {
		t.Fatalf("last full response should still be fresh on restart: %v", err)
	}
	if !restart.policy.allow(key.NewNode().Public(), peer.Node, 1) {
		t.Fatal("missing restored grant")
	}
}
