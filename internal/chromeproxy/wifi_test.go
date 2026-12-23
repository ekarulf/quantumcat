package chromeproxy

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
)

func TestWiFiStatus(t *testing.T) {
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
	home, _ := descriptor(t, "local")
	ordinary, _ := descriptor(t, "filtered")
	base := homeConfig(t, home, "10.1.1.8", ordinary)
	grant := func(id string) string {
		return strings.Replace(base, `"lanAddress":`, `"directFor":"`+id+`","lanAddress":`, 1)
	}
	shared := strings.Replace(base, `"lanAddress":`, `"directDevices":["`+ordinary.PeerID+`","`+device.PeerID+`"],"lanAddress":`, 1)
	removed := strings.Replace(shared, `,"`+device.PeerID+`"`, "", 1)
	for _, tc := range []struct {
		name, policy string
		allowed      func() bool
		want         []bool
	}{
		{"matched", grant(device.PeerID), func() bool { return true }, []bool{true, false}},
		{"shared", shared, func() bool { return true }, []bool{true, false}},
		{"shared denied", shared, func() bool { return false }, []bool{false}},
		{"shared unavailable", shared, nil, []bool{false}},
		{"removed", removed, func() bool { t.Error("queried Wi-Fi for removed device"); return true }, []bool{false}},
		{"other", grant(ordinary.PeerID), func() bool { return true }, []bool{false}},
		{"legacy", base, func() bool { return true }, []bool{false}},
		{"denied", grant(device.PeerID), func() bool { return false }, []bool{false}},
		{"unavailable", grant(device.PeerID), nil, []bool{false}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var wifi, lan []bool
			var counts []int
			err := RunWithWiFiStatus(ctx, slices.Clone(seed), tc.policy, netip.MustParseAddr("192.0.2.1"),
				func(n int) { counts = append(counts, n); cancel() },
				func(ready bool) { lan = append(lan, ready) }, func(n int64) {
					// Android treats the first nonnegative count as confirmation
					// that its initial Wi-Fi decision has been published.
					if n == 0 && len(wifi) == 0 {
						t.Error("direct count became ready before Wi-Fi eligibility")
					}
				}, tc.allowed,
				func(ready bool) { wifi = append(wifi, ready) }, waitForClose(t))
			if !errors.Is(err, context.Canceled) || !slices.Equal(wifi, tc.want) ||
				!slices.Equal(lan, []bool{false}) || !slices.Equal(counts, []int{0}) {
				t.Fatalf("Wi-Fi %v, LAN %v, server count %v, err %v", wifi, lan, counts, err)
			}
		})
	}
}

func TestWiFiRevocation(t *testing.T) {
	for _, cause := range []string{"monitor", "request", "shutdown"} {
		t.Run(cause, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				var allowed atomic.Bool
				allowed.Store(true)
				var wifi []bool
				path := newWiFiPath(ctx, true, allowed.Load, func(b bool) { wifi = append(wifi, b) })
				pool := peerPool{wifi: path, slots: make([]Peer, 1)}
				if path == nil || !slices.Equal(pool.candidates(), []Peer{path}) {
					t.Fatal("Wi-Fi unavailable without authenticated peers")
				}
				if _, err := path.DialTCPPort(ctx, Port); !errors.Is(err, errHomePath) {
					t.Fatal("Wi-Fi opened a forwarded connection")
				}
				next := &offlinePeer{}
				pool.set(0, next)
				snapshot := pool.candidates()
				if !slices.Equal(snapshot, []Peer{path, next}) {
					t.Fatal("approved Wi-Fi lost priority")
				}
				go path.watch()
				browser, frontend := net.Pipe()
				defer browser.Close()
				// Android requires a selected network before accepting direct
				// traffic. The partial request never reaches a socket dial.
				go forward(WithAndroidNetwork(ctx, 1), frontend, snapshot)
				if _, err := io.WriteString(browser, "CONNECT "); err != nil {
					t.Fatal(err)
				}
				allowed.Store(false)
				switch cause {
				case "monitor":
					synctest.Sleep(time.Second + time.Millisecond)
				case "request":
					if path.verifyDirect(ctx) {
						t.Fatal("revoked path admitted a new request")
					}
				case "shutdown":
					cancel()
				}
				synctest.Wait()
				if path.directContext().Err() == nil || !slices.Equal(wifi, []bool{true, false}) {
					t.Fatal("path still eligible")
				}
				if _, err := browser.Read(make([]byte, 1)); !errors.Is(err, io.EOF) || next.calls.Load() != 0 {
					t.Fatal("active connection survived or replayed after revocation")
				}
				allowed.Store(true)
				if path.verifyDirect(t.Context()) || !slices.Equal(pool.candidates(), []Peer{next}) {
					t.Fatal("retired path reactivated")
				}
				// Even a snapshot from before revocation can only reach the filtered proxy.
				c, stale := net.Pipe()
				defer c.Close()
				forward(t.Context(), stale, snapshot)
				if next.calls.Load() != 1 {
					t.Fatal("no filtered fallback")
				}
			})
		})
	}
}
