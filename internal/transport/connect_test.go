package transport

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
)

// Use a real relay and handshake. Only the map lookup is simulated, since
// the production map validator deliberately rejects test-only TLS settings.
func TestConnectWithSavedRelayMap(t *testing.T) {
	relay := derpserver.New(key.NewNode(), t.Logf)
	httpRelay := httptest.NewTLSServer(derpserver.Handler(relay))
	defer httpRelay.Close()
	defer relay.Close()
	stun, closeSTUN := stuntest.ServeWithPacketListener(t, nettype.Std{})
	defer closeSTUN()
	region := &tailcfg.DERPRegion{RegionID: 903, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "local", RegionID: 903, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		DERPPort: httpRelay.Listener.Addr().(*net.TCPAddr).Port, STUNPort: stun.Port, STUNTestIP: "127.0.0.1", InsecureForTests: true,
	}}}
	si, err := software.Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer si.Destroy()
	ci, err := software.Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer ci.Destroy()
	sp, _ := si.PublicKey(t.Context())
	cp, _ := ci.PublicKey(t.Context())
	server := Server(si, sp, key.NewNode(), func(yield func(protocol.PeerID, []byte) bool) { yield(protocol.ID(cp), cp) })
	server.Region, server.Logf = region, t.Logf
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	good := server.TailcatAddr()
	previous, err := tailcat.ParseAddr(good)
	if err != nil {
		t.Fatal(err)
	}
	previous.Region[0].Nodes[0].DERPPort = 1
	ref := &config.RelayMap{Network: "qcat", Region: 903, Fetched: time.Now().Add(-2 * time.Hour).Unix()}
	for _, tc := range []struct {
		name   string
		saved  tailcat.Addr
		ref    *config.RelayMap
		update *tailcfg.DERPRegion
		err    error
	}{
		{"changed nodes", previous.Addr(), ref, region, nil},
		{"map unavailable", good, ref, nil, errors.New("offline")},
		{"map fresh", good, ref, nil, nil},
		{"wrong region", good, ref, &tailcfg.DERPRegion{RegionID: 904}, nil},
		{"file or old pin", good, nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Client(ci, software.NewKEM, sp, tc.saved)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			c.Logf = t.Logf
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			called := false
			err = connect(ctx, c, tc.ref, func(ctx context.Context, got config.RelayMap) (*tailcfg.DERPRegion, error) {
				if called || tc.ref == nil || got != *ref {
					t.Fatal("unexpected map lookup")
				}
				called = true
				return tc.update, tc.err
			})
			if err != nil || called != (tc.ref != nil) || c.Server != good {
				t.Fatal("pinned connection did not use expected keys and nodes", err)
			}
		})
	}
}
