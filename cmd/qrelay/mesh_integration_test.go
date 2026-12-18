package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"tailscale.com/derp"
	"tailscale.com/derp/derphttp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/metrics"
	"tailscale.com/types/key"
)

type testMeshRelay struct {
	s      *derpserver.Server
	p      *policy
	public string
	mesh   *httptest.Server
}

func newTestMeshRelay(t *testing.T, servers map[key.NodePublic]string) *testMeshRelay {
	t.Helper()
	s := derpserver.New(key.NewNode(), t.Logf)
	t.Cleanup(func() { s.Close() })
	if err := s.SetMeshKey(strings.Repeat("ab", 32)); err != nil {
		t.Fatal(err)
	}
	p := newPolicy(servers)
	public := httptest.NewServer(relayHandler(s, p.allow))
	t.Cleanup(public.Close)
	mux := http.NewServeMux()
	mux.Handle(meshPath, meshHandler(s, p))
	mesh := httptest.NewTLSServer(mux)
	t.Cleanup(mesh.Close)
	return &testMeshRelay{s, p, public.Listener.Addr().String(), mesh}
}

func (r *testMeshRelay) clientTo(t *testing.T, dst *testMeshRelay) *derphttp.Client {
	t.Helper()
	c, err := newMeshClient(r.s, dst.mesh.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(dst.mesh.Certificate())
	c.TLSConfig = &tls.Config{RootCAs: roots}
	return c
}

func (r *testMeshRelay) watch(t *testing.T, dst *testMeshRelay, want int) {
	t.Helper()
	c := r.clientTo(t, dst)
	done := make(chan struct{})
	go func() {
		defer close(done)
		runMeshPeer(t.Context(), r.s, dst.mesh.Listener.Addr().String(), c)
	}()
	t.Cleanup(func() {
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Error("mesh watcher did not stop on cancellation")
		}
	})
	r.waitRoutes(t, want)
}

// Wait for asynchronous route announcements and withdrawals.
func (r *testMeshRelay) waitRoutes(t *testing.T, want int) {
	t.Helper()
	n := r.s.ExpVar(false).(*metrics.Set).Get("gauge_clients_remote")
	for deadline := time.Now().Add(3 * time.Second); ; {
		if n.String() == strconv.Itoa(want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("remote clients = %s, want %d", n, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestMeshRelayPacketPolicy(t *testing.T) {
	server, stale := key.NewNode(), key.NewNode()
	a := newTestMeshRelay(t, map[key.NodePublic]string{server.Public(): "server", stale.Public(): "stale"})
	b := newTestMeshRelay(t, map[key.NodePublic]string{server.Public(): "server"})
	host := relayTestPeer(t, a.public, server, false)
	removed := relayTestPeer(t, a.public, stale, false)
	right := relayTestPeer(t, b.public, key.NewNode(), true)
	a.watch(t, b, 1)
	b.watch(t, a, 2)
	left := relayTestPeer(t, a.public, key.NewNode(), false)
	b.waitRoutes(t, 3)

	send := func(src, dst *derp.Client, data string) {
		t.Helper()
		if err := src.Send(dst.PublicKey(), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	check := func(src, dst *derp.Client, data string) {
		t.Helper()
		send(src, dst, data)
		msg, err := dst.Recv()
		if err != nil {
			t.Fatal(err)
		}
		p, ok := msg.(derp.ReceivedPacket)
		if !ok || p.Source != src.PublicKey() || string(p.Data) != data {
			t.Fatalf("expected %q from %v, received %#v", data, src.PublicKey(), msg)
		}
	}
	check(right, host, "request")
	check(host, right, "response")
	// The sending relay must reject ordinary client-to-client traffic.
	// Only the receiving relay knows the stale server is no longer allowed.
	// Synchronize each sender with host before sending the marker over the
	// same mesh connection so any leaked packet arrives before that marker.
	for _, src := range []*derp.Client{left, removed} {
		send(src, right, "blocked")
		check(src, host, "barrier")
		check(host, right, "marker")
	}
	if a.p.denied.Load() != 1 || b.p.denied.Load() != 1 {
		t.Fatalf("expected one policy drop at each relay, got %d and %d", a.p.denied.Load(), b.p.denied.Load())
	}
	if b.p.servers[server.Public()].out.Load() != 0 || a.p.forwarded.Load() != 1 || b.p.forwarded.Load() != 3 {
		t.Fatal("mesh packets must be counted on receipt without charging the same payload twice")
	}
	// A public client attempting to watch must be disconnected and its
	// previously advertised route withdrawn from the other relay.
	if err := left.WatchConnectionChanges(); err != nil {
		t.Fatal(err)
	}
	b.waitRoutes(t, 2)
}

func TestMeshRequiresPSK(t *testing.T) {
	servers := map[key.NodePublic]string{key.NewNode().Public(): "server"}
	a, b := newTestMeshRelay(t, servers), newTestMeshRelay(t, servers)
	wrong, err := key.ParseDERPMesh(strings.Repeat("cd", 32))
	if err != nil {
		t.Fatal(err)
	}
	for name, k := range map[string]key.DERPMesh{"missing": {}, "wrong": wrong} {
		t.Run(name, func(t *testing.T) {
			c := a.clientTo(t, b)
			defer c.Close()
			c.MeshKey = k
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			context.AfterFunc(ctx, func() { c.Close() })
			if err := c.Connect(ctx); err != nil {
				t.Fatal(err)
			}
			// DERP may send ServerInfo before processing the watch request.
			m, err := c.Recv()
			if _, ok := m.(derp.ServerInfoMessage); ok {
				m, err = c.Recv()
			}
			if err == nil || ctx.Err() != nil {
				t.Fatalf("expected mesh watch rejection, got %T, %v", m, err)
			}
		})
	}
}
