package chromeproxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
)

func TestDirectDevicePolicy(t *testing.T) {
	seed, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(seed)
	raw, err := Public(seed)
	if err != nil {
		t.Fatal(err)
	}
	var device config.Peer
	if err := json.Unmarshal([]byte(raw), &device); err != nil {
		t.Fatal(err)
	}
	local, _ := descriptor(t, "local")
	remote, _ := descriptor(t, "remote")
	base := homeConfig(t, local, "10.1.1.7", remote)
	policy := func(fields string) string { return strings.Replace(base, `"lanAddress":`, fields+`,"lanAddress":`, 1) }
	grant := `"directFor":"` + device.PeerID + `"`
	for name, fields := range map[string]string{
		"empty":             `"directFor":""`,
		"null":              `"directFor":null`,
		"missing prefix":    `"directFor":"` + strings.TrimPrefix(device.PeerID, "qpeer:") + `"`,
		"unrecognized case": strings.Replace(grant, "directFor", "DirectFor", 1),
		"duplicate":         grant + "," + grant,
		"list":              `"directFor":["` + device.PeerID + `"]`,
		"wildcard":          `"directFor":"*"`,
	} {
		if _, err := Describe(policy(fields)); err == nil {
			t.Errorf("accepted %s authorization", name)
		}
	}
	for _, test := range []struct {
		name, servers string
		counts        []int64
	}{
		{"matched", policy(grant), []int64{0}},
		{"other", policy(`"directFor":"` + remote.PeerID + `"`), nil},
		{"legacy", base, nil},
		{"ordinary", encode(t, remote), nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var counts []int64
			err := RunWithDirectStatus(ctx, slices.Clone(seed), test.servers, netip.MustParseAddr("192.0.2.1"), func(int) { cancel() }, nil,
				func(n int64) { counts = append(counts, n) }, waitForClose(t))
			if !errors.Is(err, context.Canceled) || !slices.Equal(counts, test.counts) {
				t.Fatalf("direct count %v, err %v", counts, err)
			}
		})
	}
}

func TestSharedDevicePolicy(t *testing.T) {
	local, _ := descriptor(t, "local")
	remote, _ := descriptor(t, "remote")
	base := homeConfig(t, local, "10.1.1.7", remote)
	policy := func(fields string) string { return strings.Replace(base, `"lanAddress":`, fields+`,"lanAddress":`, 1) }
	grant := func(ids ...string) string {
		raw, err := json.Marshal(ids)
		if err != nil {
			t.Fatal(err)
		}
		return `"directDevices":` + string(raw)
	}
	newDevice := func() (*software.Identity, string) {
		id, err := software.Generate()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(id.Destroy)
		pub, err := id.PublicKey(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return id, protocol.ID(pub).String()
	}
	first, a := newDevice()
	second, b := newDevice()
	other, _ := newDevice()
	shared := grant(a, b)
	list, err := parseServers(policy(shared))
	if err != nil || !list.allowsDirect(t.Context(), first) || !list.allowsDirect(t.Context(), second) ||
		list.allowsDirect(t.Context(), other) || list.allowsDirect(t.Context(), nil) {
		t.Fatalf("shared device membership: %v", err)
	}
	// Each replacement session derives permissions solely from the new list.
	updated, err := parseServers(policy(grant(b)))
	if err != nil || updated.allowsDirect(t.Context(), first) || !updated.allowsDirect(t.Context(), second) {
		t.Fatalf("removing one device changed the wrong permissions: %v", err)
	}
	ids := []string{a, b}
	for i := range maxDirectDevices - 1 {
		ids = append(ids, protocol.PeerID{byte(i)}.String())
	}
	want, err := Describe(base)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Describe(policy(grant(ids[:maxDirectDevices]...))); err != nil || got != want {
		t.Fatalf("maximum list failed or exposed device IDs in server descriptions: %v", err)
	}
	for name, fields := range map[string]string{
		"empty":             `"directDevices":[]`,
		"null":              `"directDevices":null`,
		"single string":     `"directDevices":"` + a + `"`,
		"non-string":        `"directDevices":["` + a + `",42]`,
		"null item":         `"directDevices":["` + a + `",null]`,
		"empty item":        grant(a, ""),
		"wildcard":          grant(a, "*"),
		"missing prefix":    grant(a, strings.TrimPrefix(b, "qpeer:")),
		"noncanonical":      grant(a, b[:len(b)-1]+"B"),
		"duplicate device":  grant(a, b, a),
		"too many":          grant(ids...),
		"duplicate field":   shared + "," + shared,
		"unrecognized case": strings.Replace(shared, "directDevices", "DirectDevices", 1),
		"mixed grants":      shared + `,"directFor":"` + a + `"`,
		"mixed null":        shared + `,"directFor":null`,
	} {
		if got, err := Describe(policy(fields)); err == nil || got != "" || strings.Contains(err.Error(), a) {
			t.Errorf("unsafe shared policy result for %s", name)
		}
	}
}

type proofFixture struct {
	fakeHome
	probes   atomic.Int32
	pings    atomic.Int32
	silent   atomic.Bool
	probeErr error
	pong     func(context.Context) (*ipnstate.PingResult, error)
}

func (f *proofFixture) Probe(context.Context) error {
	f.probes.Add(1)
	return f.probeErr
}
func (f *proofFixture) DiscoPing(ctx context.Context) (*ipnstate.PingResult, error) {
	f.pings.Add(1)
	if f.silent.Load() {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return f.pong(ctx)
}

func published(g *homeGate) *homePath {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.active
}

func directGate(t *testing.T) (*homeGate, *proofFixture, *ipnstate.PingResult) {
	t.Helper()
	node := key.NewNode().Public()
	const ep = "10.65.11.4:5319"
	f := new(proofFixture)
	f.status.Store(routeStatus(node, ep))
	pong := &ipnstate.PingResult{NodeIP: tailcat.NodeAddress(node).String(), Endpoint: ep}
	f.pong = func(context.Context) (*ipnstate.PingResult, error) { return pong, nil }
	g := &homeGate{ctx: t.Context(), client: f, direct: true, target: homeTarget{node: node, ip: netip.MustParseAddr("10.65.11.4")}, publish: func(Peer) {}}
	g.setOnline(true)
	t.Cleanup(func() { g.setOnline(false) })
	if published(g) != nil {
		t.Fatal("cached status granted direct access")
	}
	return g, f, pong
}

func TestDirectProof(t *testing.T) {
	g, c, _ := directGate(t)
	if !g.prove(t.Context(), nil) {
		t.Fatal("valid initial proof refused")
	}
	p := published(g)
	if p == nil || !p.directMode() || !p.verifyDirect(t.Context()) || !p.verifyDirect(t.Context()) {
		t.Fatal("fresh direct verification failed")
	}
	if c.probes.Load() != 3 || c.pings.Load() != 3 {
		t.Fatal("reused a prior proof")
	}
	if _, err := p.DialTCPPort(t.Context(), Port); !errors.Is(err, errHomePath) {
		t.Fatal("home proxy dial allowed in direct mode")
	}
	c.probeErr = errors.New("lease lost")
	if p.verifyDirect(t.Context()) || p.ctx.Err() == nil || published(g) != nil {
		t.Fatal("failed authenticated path was retained")
	}
	c.probeErr = nil
	if !g.prove(t.Context(), nil) || p.verifyDirect(t.Context()) {
		t.Fatal("stale path reactivated")
	}
}

func TestDirectRequiresMatchingPong(t *testing.T) {
	for name, change := range map[string]func(*ipnstate.PingResult){
		"wrong node": func(r *ipnstate.PingResult) { r.NodeIP = "::1" },
		"wrong port": func(r *ipnstate.PingResult) { r.Endpoint = "10.65.11.4:5320" },
		"public":     func(r *ipnstate.PingResult) { r.Endpoint = "192.0.2.1:5319" },
		"DERP":       func(r *ipnstate.PingResult) { r.DERPRegionID = 1 },
		"peer relay": func(r *ipnstate.PingResult) { r.PeerRelay = "relay" },
		"local":      func(r *ipnstate.PingResult) { r.IsLocalIP = true },
		"error":      func(r *ipnstate.PingResult) { r.Err = "offline" },
	} {
		t.Run(name, func(t *testing.T) {
			g, _, pong := directGate(t)
			change(pong)
			if g.prove(t.Context(), nil) || published(g) != nil {
				t.Fatal("unverified path admitted")
			}
		})
	}
	t.Run("moved during proof", func(t *testing.T) {
		g, c, pong := directGate(t)
		c.pong = func(context.Context) (*ipnstate.PingResult, error) {
			c.status.Store(routeStatus(g.target.node, ""))
			return pong, nil
		}
		if g.prove(t.Context(), nil) || published(g) != nil {
			t.Fatal("changed endpoint admitted")
		}
	})
}

func TestDirectExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, _, _ := directGate(t)
		if !g.prove(t.Context(), nil) {
			t.Fatal("proof failed")
		}
		active := published(g)
		// No monitor. A stalled worker must not extend access.
		synctest.Sleep(proofLifetime + time.Millisecond)
		if active.ctx.Err() == nil || published(g) != nil {
			t.Fatal("expired evidence retained")
		}
	})
}

func TestDirectWatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, c, _ := directGate(t)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		g.ctx = ctx
		go g.watch()
		synctest.Sleep(3*proofInterval + time.Millisecond)
		if c.pings.Load() != 3 || published(g) == nil {
			t.Fatal("monitor did not maintain fresh eligibility")
		}
		path := published(g)
		c.silent.Store(true)
		synctest.Sleep(proofInterval + proofTimeout + time.Millisecond)
		if path.ctx.Err() == nil || published(g) != nil {
			t.Fatal("missed proof left direct path open")
		}
	})
}

func TestDirectCancelPendingProof(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g, c, _ := directGate(t)
		if !g.prove(t.Context(), nil) {
			t.Fatal("initial proof failed")
		}
		p := published(g)
		c.silent.Store(true)
		results := make(chan bool, 5)
		for range cap(results) {
			go func() { results <- p.verifyDirect(t.Context()) }()
		}
		synctest.Wait()
		if c.pings.Load() != 2 {
			t.Fatal("concurrent requests duplicated the in-flight probe")
		}
		g.setOnline(false)
		for range cap(results) {
			if <-results {
				t.Fatal("canceled probe granted access")
			}
		}
		if p.ctx.Err() == nil || published(g) != nil {
			t.Fatal("cancellation did not retire active streams")
		}
	})
}
