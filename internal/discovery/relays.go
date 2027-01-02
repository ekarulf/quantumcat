package discovery

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"tailscale.com/tailcfg"
	"tailscale.com/util/dnsname"
)

const (
	maxRelayMap = 1 << 20
	mapLifetime = time.Hour
)

// ResolveRelays revalidates the saved provider and region, without sending
// a peer ID or consulting discovery. The caller retains the original route
// on a nil result or error and always retains its pinned server keys.
func ResolveRelays(ctx context.Context, ref config.RelayMap) (*tailcfg.DERPRegion, error) {
	return newClient().resolveRelays(ctx, ref)
}

func (c client) resolveRelays(ctx context.Context, ref config.RelayMap) (*tailcfg.DERPRegion, error) {
	if ref.Validate() != nil {
		return nil, errRoute
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	id := tailcfg.DERPRegionID(ref.Region)
	dm, err := c.loadMap(ctx, ref.Origin, ref.Network, id, ref.Fetched)
	if dm == nil {
		return nil, err
	}
	return dm.Regions[id], nil
}

var sharedRelayMaps relayMaps

// Serialize fetches per provider, including concurrent tunnel starts. Keep
// bytes, not mutable DERP nodes that would be shared between connections.
type relayMaps struct {
	mu        sync.Mutex
	providers map[string]*relayProvider
}

type relayProvider struct {
	busy   chan struct{}
	data   []byte
	etag   string
	stored time.Time
}

func (m *relayMaps) provider(url string) *relayProvider {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p := m.providers[url]; p != nil {
		return p
	}
	if m.providers == nil {
		m.providers = make(map[string]*relayProvider)
	}
	// Bound memory even if many different self-hosted maps are selected.
	if len(m.providers) >= 16 {
		for key := range m.providers {
			delete(m.providers, key)
			break
		}
	}
	p := &relayProvider{busy: make(chan struct{}, 1)}
	m.providers[url] = p
	return p
}

// A zero saved time is an initial pairing and always requires a live map.
// For a subsequent connection, prefer the saved route to any older cache.
func (c client) loadMap(ctx context.Context, origin, network string, id tailcfg.DERPRegionID, saved int64) (*tailcfg.DERPMap, error) {
	url := mapURL(origin, network)
	if url == "" {
		return nil, errRoute
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p := c.maps.provider(url)
	select {
	case p.busy <- struct{}{}:
		defer func() { <-p.busy }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	now := c.now()
	var cached *tailcfg.DERPMap
	var etag string
	private := network == "private"
	if saved != 0 {
		if p.stored.Unix() >= saved && !p.stored.After(now) {
			cached = validatedMap(p.data, id, private)
		}
		// Another process may have refreshed this map in the meantime.
		if relayMapCache != nil && (cached == nil || now.Sub(p.stored) >= mapLifetime) {
			data, tag, at, ok := relayMapCache.Get(url)
			if ok && at.Unix() >= saved && !at.After(now) && (cached == nil || at.After(p.stored)) {
				if dm := validatedMap(data, id, private); dm != nil {
					p.data, p.etag, p.stored = data, tag, at
					cached = dm
				}
			}
		}
		if cached != nil {
			etag = p.etag
			if p.stored.Unix() > saved && now.Sub(p.stored) < mapLifetime {
				return cached, nil
			}
		}
		if age := now.Sub(time.Unix(saved, 0)); age >= 0 && age < mapLifetime {
			return nil, nil
		}
	}

	res, err := c.requestETag(ctx, http.MethodGet, url, nil, etag)
	var data []byte
	var dm *tailcfg.DERPMap
	var unchanged bool
	if err == nil {
		defer res.Body.Close()
		if res.StatusCode == http.StatusNotModified && etag != "" {
			data, dm = p.data, cached
			unchanged = p.stored.Unix() == saved
		} else {
			data, err = readJSON(res, maxRelayMap)
			if err == nil {
				etag = res.Header.Get("ETag")
				if len(etag) > 4096 {
					etag = ""
				}
				dm = validatedMap(data, id, private)
			}
		}
	}
	if dm == nil {
		if cached != nil && p.stored.Unix() > saved {
			return cached, nil
		}
		return nil, errTemporary
	}
	p.data, p.etag, p.stored = data, etag, c.now()
	if relayMapCache != nil {
		_ = relayMapCache.Put(url, data, etag)
	}
	if unchanged {
		return nil, nil
	}
	return dm, nil
}

func validatedMap(data []byte, id tailcfg.DERPRegionID, private bool) *tailcfg.DERPMap {
	var dm tailcfg.DERPMap
	if len(data) > maxRelayMap || json.Unmarshal(data, &dm) != nil || !regionOK(id, dm.Regions[id], private) {
		return nil
	}
	// Mirror Tailcat's embedded addresses: STUN-only nodes cannot relay.
	reg := dm.Regions[id]
	reg.Nodes = slices.DeleteFunc(reg.Nodes, func(n *tailcfg.DERPNode) bool { return n.STUNOnly })
	return &dm
}

func relayHost(host string, private bool) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return private && ip.Zone() == "" && !ip.Is4In6()
	}
	if host == "" || len(host) > 253 || strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") ||
		dnsname.ValidHostname(host) != nil {
		return false
	}
	host = strings.ToLower(host)
	return private || (strings.Contains(host, ".") && !strings.HasSuffix(host, ".localhost") && !strings.HasSuffix(host, ".local"))
}

// A self-hosted map may pin a self-signed relay certificate using
// tailcfg.DERPNode.CertName's exact lowercase SHA-256 representation.
func relayCert(name string, private bool) bool {
	if pin, ok := strings.CutPrefix(name, "sha256-raw:"); ok {
		if !private || len(pin) != 64 || strings.ToLower(pin) != pin {
			return false
		}
		_, err := hex.DecodeString(pin)
		return err == nil
	}
	return name == "" || relayHost(name, private)
}

var sharedIPv4 = netip.MustParsePrefix("100.64.0.0/10")

func relayIP(text string, ipv4, private bool) bool {
	if text == "" || text == "none" {
		return true
	}
	ip, err := netip.ParseAddr(text)
	if err != nil || ip.Is4() != ipv4 || ip.Is4In6() || ip.Zone() != "" {
		return false
	}
	return private || (ip.IsGlobalUnicast() && !ip.IsPrivate() && !sharedIPv4.Contains(ip))
}
