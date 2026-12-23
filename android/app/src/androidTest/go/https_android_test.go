//go:build android && cgo

// Optional standalone emulator test. Build with go test -c for Android.
// Supply QCAT_TEST_NETWORK only for the emulator's current validated Wi-Fi.
// No VPN profile, real device identity, or admin configuration is used.
package httpscheck

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/chromeproxy"
	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/tailscale/tailcat"
	"github.com/tailscale/wireguard-go/tun"
	"github.com/tailscale/wireguard-go/tun/netstack"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func disposable(t *testing.T, name string) config.Peer {
	t.Helper()
	seed, err := chromeproxy.Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(seed)
	raw, err := chromeproxy.Public(seed)
	if err != nil {
		t.Fatal(err)
	}
	var p config.Peer
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatal(err)
	}
	node := key.NewNode()
	ci := tailcat.ConnInfo{
		ServerPublic:      tailcat.NodePublic{NodePublic: node.Public()},
		ServerDiscoPublic: tailcat.DiscoPublicForNode(node),
		Region: []*tailcfg.DERPRegion{{RegionID: 1, Nodes: []*tailcfg.DERPNode{{
			Name: "fixture", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none", DERPPort: 1, STUNPort: -1,
		}}}},
	}
	p.Name, p.Endpoint = name, ci.Addr()
	return p
}

func packets(from, to tun.Device) {
	b := make([]byte, 65536+2*tun.ReadPacketSpacing)
	parts := make([]tun.ReadPacket, from.BatchSize())
	for {
		n, err := from.Read(b, parts)
		if err != nil {
			return
		}
		for _, pkt := range parts[:n] {
			if _, err := to.Write([][]byte{b[pkt.Offset : pkt.Offset+pkt.Size]}, 0); err != nil {
				return
			}
		}
	}
}

func TestColdHTTPS(t *testing.T) {
	handle, err := strconv.ParseUint(os.Getenv("QCAT_TEST_NETWORK"), 10, 64)
	if err != nil || handle == 0 {
		t.Skip("select a validated emulator network first")
	}
	ctx, cancel := context.WithTimeout(chromeproxy.WithAndroidNetwork(t.Context(), handle), 25*time.Second)
	defer cancel()
	seed, err := chromeproxy.Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(seed)
	raw, err := chromeproxy.Public(seed)
	if err != nil {
		t.Fatal(err)
	}
	var device config.Peer
	if err = json.Unmarshal([]byte(raw), &device); err != nil {
		t.Fatal(err)
	}
	policy, err := json.Marshal(map[string]any{
		"servers": []config.Peer{disposable(t, "away")},
		"home":    map[string]any{"server": disposable(t, "home"), "lanAddress": "192.168.240.42", "directFor": device.PeerID},
	})
	if err != nil {
		t.Fatal(err)
	}
	nic, browser, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("198.18.47.49")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	var trusted atomic.Bool
	var count atomic.Int64
	var checks atomic.Int32
	started := make(chan struct{})
	done := make(chan error, 1)
	target := netip.MustParseAddrPort("198.18.47.50:4750")
	go func() {
		done <- chromeproxy.RunWithWiFiStatus(ctx, seed, string(policy), target.Addr(), nil, nil, count.Store,
			func() bool { checks.Add(1); return true }, trusted.Store, func(ctx context.Context, proxy tun.Device) error {
				var wg sync.WaitGroup
				wg.Go(func() { packets(nic, proxy) })
				wg.Go(func() { packets(proxy, nic) })
				close(started)
				<-ctx.Done()
				nic.Close()
				wg.Wait()
				return ctx.Err()
			})
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	defer func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("VPN stop: %v", err)
		}
	}()
	if !trusted.Load() || count.Load() != 0 {
		t.Fatal("no fresh direct grant")
	}
	tr := &http.Transport{
		Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: target.String()}),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != target.String() {
				return nil, errors.New("unexpected destination")
			}
			return browser.DialContextTCPAddrPort(ctx, target)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, "GET", "https://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	// A single RoundTrip uses ordinary certificate verification and never follows redirects.
	resp, err := tr.RoundTrip(request)
	if err != nil {
		t.Fatalf("HTTPS direct count %d: %v", count.Load(), err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil || resp.StatusCode != 200 || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 ||
		!strings.Contains(string(data), "Example Domain") || count.Load() != 1 || checks.Load() < 4 {
		t.Fatalf("unexpected response HTTP %d, direct %d, checks %d, read error %v", resp.StatusCode, count.Load(), checks.Load(), err)
	}
	t.Logf("cold verified HTTPS 200, direct connections %d, checks %d, elapsed %s", count.Load(), checks.Load(), time.Since(start))
}
