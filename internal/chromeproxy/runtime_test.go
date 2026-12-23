package chromeproxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/tailscale/tailcat"
	"github.com/tailscale/wireguard-go/tun"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func descriptor(t *testing.T, name string) (config.Peer, tailcat.ConnInfo) {
	t.Helper()
	keypair, err := software.Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer keypair.Destroy()
	pub, err := keypair.PublicKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	node := key.NewNode()
	info := tailcat.ConnInfo{
		ServerPublic:      tailcat.NodePublic{NodePublic: node.Public()},
		ServerDiscoPublic: tailcat.DiscoPublicForNode(node),
		RegionID:          1,
	}
	return config.Peer{
		Version: config.PeerVersion, Name: name, PeerID: protocol.ID(pub).String(),
		PublicKey: pub, Endpoint: info.Addr(),
	}, info
}

func encode(t *testing.T, peers ...config.Peer) string {
	t.Helper()
	data, err := json.Marshal(peers)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestDeviceIdentity(t *testing.T) {
	seed, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(seed)
	raw, err := Public(seed)
	if err != nil {
		t.Fatal(err)
	}
	var p config.Peer
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&p) != nil || p.Validate() != nil || p.Name != "chromebook" || p.Endpoint != "" {
		t.Fatal("expected a standard .qpeer client descriptor")
	}
	if strings.Contains(raw, base64.StdEncoding.EncodeToString(seed)) {
		t.Fatal("private seed in export")
	}
	if again, err := Public(seed); err != nil || raw != again {
		t.Fatal("reopening the stored key changed the public identity")
	}
	if _, err := Public(seed[:len(seed)-1]); err == nil {
		t.Fatal("accepted a truncated key")
	}
}

func TestDescribe(t *testing.T) {
	a, relay := descriptor(t, "first")
	b, _ := descriptor(t, "second")
	servers := encode(t, a, b)
	names, err := Describe(servers)
	if err != nil || names != "first "+a.PeerID+"\nsecond "+b.PeerID {
		t.Fatalf("description mismatch: %v", err)
	}
	invalid := a
	invalid.PeerID = b.PeerID
	insecure := a
	relay.RegionID = 0
	relay.Region = []*tailcfg.DERPRegion{{RegionID: 1, Nodes: []*tailcfg.DERPNode{{HostName: "test.invalid", InsecureForTests: true}}}}
	insecure.Endpoint = relay.Addr()
	for why, input := range map[string]string{
		"no servers": "[]", "malformed": "[null]", "extra JSON": servers + "{}",
		"extra field":       strings.Replace(servers, "{", `{"Private":"secrettest",`, 1),
		"identity mismatch": encode(t, invalid), "duplicate": encode(t, a, a),
		"too many":       encode(t, a, b, a, b, a),
		"insecure relay": encode(t, insecure),
		"oversized":      strings.Repeat(" ", maxServers*config.MaxFile) + servers,
	} {
		if out, err := Describe(input); err == nil || out != "" || strings.Contains(err.Error(), "secrettest") {
			t.Errorf("unsafe result for %s", why)
		}
	}
}

// Materialize a fixed test pool for tests that deliberately hold onto
// snapshots across changes. Live streams recheck eligibility on failure.
func (p *peerPool) candidates() []Peer {
	var peers []Peer
	var tried peerAttempts
	for {
		peer, _ := p.next(&tried)
		if peer == nil {
			return peers
		}
		peers = append(peers, peer)
	}
}

func TestPeerPriorityAndRecovery(t *testing.T) {
	var counts []int
	p := peerPool{slots: make([]Peer, 2), ready: func(n int) { counts = append(counts, n) }}
	a, b := &offlinePeer{}, &offlinePeer{}
	p.set(1, b)
	p.set(0, a)
	both := p.candidates()
	p.set(0, nil)
	p.set(0, nil)
	if !slices.Equal(both, []Peer{a, b}) || !slices.Equal(p.candidates(), []Peer{b}) {
		t.Fatal("priority or health snapshot changed")
	}
	p.set(0, a)
	if !slices.Equal(p.candidates(), both) || !slices.Equal(counts, []int{1, 2, 1, 2}) {
		t.Fatal("recovery did not restore priority")
	}
}

func TestRuntimeCancellation(t *testing.T) {
	seed, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(seed)
	a, _ := descriptor(t, "test")
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	// Cancel before any real connections can start. An idle packet reader
	// must wake when the VPN service retires this network.
	var counts []int
	err = Run(ctx, seed, encode(t, a), netip.MustParseAddr("192.0.2.2"), func(n int) {
		counts = append(counts, n)
		cancel()
	}, waitForClose(t))
	if !errors.Is(err, context.Canceled) || !slices.Equal(counts, []int{0}) {
		t.Fatalf("startup cancellation: %v, %v", err, counts)
	}
}

func waitForClose(t *testing.T) func(context.Context, tun.Device) error {
	t.Helper()
	return func(_ context.Context, d tun.Device) error {
		_, err := d.Read(make([]byte, MTU+2*tun.ReadPacketSpacing), make([]tun.ReadPacket, 1))
		if !errors.Is(err, os.ErrClosed) {
			t.Errorf("unexpected read: %v", err)
		}
		if _, err = d.Write([][]byte{bytes.Repeat([]byte{1}, 20)}, 0); !errors.Is(err, os.ErrClosed) {
			t.Errorf("packet write after shutdown: %v", err)
		}
		return err
	}
}

func TestPumpFailure(t *testing.T) {
	failure := errors.New("test TUN failure")
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	err := run(ctx, nil, serverList{}, netip.MustParseAddr("192.0.2.2"), nil, nil, func(context.Context, tun.Device) error {
		return failure
	})
	if !errors.Is(err, failure) {
		t.Fatalf("pump startup error: %v", err)
	}
}
