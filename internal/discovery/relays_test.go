package discovery

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
)

// Never seed the user's map cache with synthetic provider responses.
func init() { relayMapCache = nil }

func TestRelayRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		key, r, dm := fixture(t)
		raw, err := r.sign(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		link, _ := URL(DefaultOrigin, r.ID)
		var maps, lookups int
		c := clientFor(func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch req.URL.String() {
			case link:
				lookups++
				w.Write(raw)
			case "https://qcat.dev/derpmap.json":
				maps++
				tag := req.Header.Get("If-None-Match")
				switch maps {
				case 1:
					w.Header().Set("ETag", `"v1"`)
				case 2, 3:
					if tag != `"v1"` {
						t.Fatal("missing conditional refresh")
					}
					if maps == 2 {
						w.WriteHeader(http.StatusNotModified)
						return
					}
					w.Header().Set("ETag", `"v2"`)
					dm.Regions[903].Nodes[0].HostName = "updated.example.org"
				default:
					if tag != `"v2"` {
						t.Fatal("lost updated validator")
					}
					dm.Regions[903].Nodes[0].InsecureForTests = true
				}
				json.NewEncoder(w).Encode(dm)
			default:
				t.Fatal("unexpected destination")
			}
		})
		p, err := c.fetch(t.Context(), link)
		if err != nil {
			t.Fatal(err)
		}
		ref := p.Relay
		if ref == nil || ref.Fetched != time.Now().Unix() || ref.Network != "qcat" || ref.Region != 903 || ref.Origin != "" {
			t.Fatal("provider reference absent or incorrect")
		}
		ci, err := tailcat.ParseAddr(p.Endpoint)
		node, disco := ci.ServerPublic.Raw32(), ci.ServerDiscoPublic.Raw32()
		if err != nil || !bytes.Equal(node[:], r.Node) || !bytes.Equal(disco[:], r.Disco) {
			t.Fatal("pairing changed pinned keys")
		}
		time.Sleep(time.Hour - time.Second)
		if got, err := c.resolveRelays(t.Context(), *ref); err != nil || got != nil || maps != 1 {
			t.Fatal("refreshed a fresh pairing", err)
		}
		time.Sleep(time.Second)
		if got, err := c.resolveRelays(t.Context(), *ref); err != nil || got != nil || maps != 2 {
			t.Fatal("304 revalidation failed", err)
		}
		time.Sleep(time.Hour - time.Second)
		if _, err := c.resolveRelays(t.Context(), *ref); err != nil || maps != 2 {
			t.Fatal("304 did not renew cache freshness", err)
		}
		time.Sleep(time.Second)
		for _, wantRequests := range []int{3, 3, 4} {
			if wantRequests == 4 {
				time.Sleep(time.Hour)
			}
			got, err := c.resolveRelays(t.Context(), *ref)
			if err != nil || maps != wantRequests || lookups != 1 || got == nil ||
				got.Nodes[0].HostName != "updated.example.org" || got.Nodes[0].InsecureForTests {
				t.Fatal("wrong route, unsafe update, or extra lookup", err)
			}
			got.Nodes[0].HostName = "mutated.example.org"
		}
	})
}

func TestRelayDiskFallback(t *testing.T) {
	cache := diskMapCache(t.TempDir())
	relayMapCache = cache
	t.Cleanup(func() { relayMapCache = nil })
	_, _, dm := fixture(t)
	data, _ := json.Marshal(dm)
	if err := cache.Put(tailcat.DefaultDERPMapURL, data, `"shared"`); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	calls := 0
	c := clientFor(func(w http.ResponseWriter, req *http.Request) {
		calls++
		if (req.Header.Get("If-None-Match") == `"shared"`) != (calls == 1) {
			t.Error("used a validator from a different map or region")
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
	c.now = func() time.Time { return now }
	ref := config.RelayMap{Network: "tailcat", Region: 903, Fetched: now.Add(-2 * time.Hour).Unix()}
	if got, err := c.resolveRelays(t.Context(), ref); err != nil || got == nil || calls != 0 {
		t.Fatal("ignored fresh disk map", err)
	}
	now = now.Add(2 * time.Hour)
	if got, err := c.resolveRelays(t.Context(), ref); err != nil || got == nil || calls != 1 {
		t.Fatal("lost newer cached map on outage", err)
	}
	ref.Fetched = now.Add(-time.Hour).Unix()
	if got, err := c.resolveRelays(t.Context(), ref); err == nil || got != nil || calls != 2 {
		t.Fatal("rolled back newer pairing with an old map")
	}
}

func TestRelayValidation(t *testing.T) {
	_, _, dm := fixture(t)
	node := dm.Regions[903].Nodes[0]
	for _, bad := range []func(*tailcfg.DERPNode){
		func(n *tailcfg.DERPNode) { n.RegionID++ },
		func(n *tailcfg.DERPNode) { n.HostName = "example.org/redirect" },
		func(n *tailcfg.DERPNode) { n.DERPPort = -1 },
		func(n *tailcfg.DERPNode) { n.STUNPort = 65536 },
		func(n *tailcfg.DERPNode) { n.InsecureForTests = true },
		func(n *tailcfg.DERPNode) { n.STUNTestIP = "127.0.0.1" },
		func(n *tailcfg.DERPNode) { n.IPv4 = "192.168.1.1" },
		func(n *tailcfg.DERPNode) { n.IPv6 = "192.0.2.1" },
		func(n *tailcfg.DERPNode) { n.IPv6 = "::ffff:127.0.0.1" },
		func(n *tailcfg.DERPNode) { n.IPv4, n.IPv6 = "none", "none" },
	} {
		changed := *node
		bad(&changed)
		dm.Regions[903].Nodes[0] = &changed
		raw, _ := json.Marshal(dm)
		if validatedMap(raw, 903, false) != nil {
			t.Errorf("accepted invalid route %+v", changed)
		}
	}
	node.IPv4, node.IPv6 = "192.168.1.1", "none"
	dm.Regions[903].Nodes[0] = node
	raw, _ := json.Marshal(dm)
	if validatedMap(raw, 903, true) == nil || validatedMap(raw, 904, true) != nil {
		t.Fatal("wrong private region")
	}
	node.HostName = node.IPv4
	node.CertName = "sha256-raw:" + strings.Repeat("ab", 32)
	raw, _ = json.Marshal(dm)
	if validatedMap(raw, 903, true) == nil || validatedMap(raw, 903, false) != nil ||
		relayCert("sha256-raw:invalid", true) || relayCert(node.CertName, false) {
		t.Fatal("invalid handling of private map certificate pins")
	}
	dm.Regions[903].Nodes[0].STUNOnly = true
	raw, _ = json.Marshal(dm)
	if got := validatedMap(raw, 903, false); got == nil || len(got.Regions[903].Nodes) != 1 || got.Regions[903].Nodes[0].Name != "b" {
		t.Fatal("STUN-only node reached a relay route")
	}
	dm.Regions[903].Nodes[1].STUNOnly = true
	raw, _ = json.Marshal(dm)
	if validatedMap(raw, 903, true) != nil {
		t.Fatal("accepted a region without any relays")
	}
}

func TestRelaySources(t *testing.T) {
	old := time.Now().Add(-2 * time.Hour).Unix()
	ref := config.RelayMap{Network: "private", Origin: "https://discover.example.org", Region: 903, Fetched: old}
	for _, origin := range []string{DefaultOrigin, "http://example.org", "https://example.org/path", "https://example.org?x", "https://user@example.org", "https://.example.org", "https://[example.org]"} {
		bad := ref
		bad.Origin = origin
		c := clientFor(func(http.ResponseWriter, *http.Request) { t.Fatal("untrusted map request") })
		if got, err := c.resolveRelays(t.Context(), bad); err == nil || got != nil {
			t.Fatal("accepted invalid provider")
		}
	}
	for _, status := range []int{200, 302, 304, 404} {
		c := clientFor(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.String() != ref.Origin+"/derpmap.json" {
				t.Fatal("followed a redirect or queried discovery")
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Location", "https://other.example.org/")
			w.WriteHeader(status)
			if status == 200 {
				w.Write(make([]byte, maxRelayMap+1))
			}
		})
		if got, err := c.resolveRelays(t.Context(), ref); err == nil || got != nil {
			t.Fatal("unsafe map response", status)
		}
	}
}

func TestConcurrentRelayStarts(t *testing.T) {
	_, _, dm := fixture(t)
	dm.Regions[904] = &tailcfg.DERPRegion{RegionID: 904, Nodes: []*tailcfg.DERPNode{{RegionID: 904, HostName: "other.example.org"}}}
	var calls atomic.Int32
	c := clientFor(func(w http.ResponseWriter, req *http.Request) {
		calls.Add(1)
		if req.URL.String() != tailcat.DefaultDERPMapURL {
			t.Error("wrong provider")
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(dm)
	})
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Go(func() {
			ref := config.RelayMap{Network: "tailcat", Region: int64(903 + i%2), Fetched: time.Now().Add(-time.Hour).Unix()}
			got, err := c.resolveRelays(t.Context(), ref)
			if err != nil || got == nil || got.RegionID.Int64() != ref.Region {
				t.Error("wrong region", err)
			}
		})
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatal("concurrent starts did not share a map")
	}
}
