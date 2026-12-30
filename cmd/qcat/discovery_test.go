package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/discovery"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/transport"
	"github.com/skip2/go-qrcode"
	"github.com/tailscale/tailcat"
	"tailscale.com/types/key"
)

func discoveryPeer(t *testing.T) (config.Peer, key.NodePrivate) {
	t.Helper()
	i, err := software.Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer i.Destroy()
	pub, err := i.PublicKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	node := key.NewNode()
	ci := tailcat.ConnInfo{ServerPublic: tailcat.NodePublic{NodePublic: node.Public()}, ServerDiscoPublic: tailcat.DiscoPublicForNode(node), RegionID: 1}
	return config.Peer{Version: config.PeerVersion, Name: "test", PeerID: protocol.ID(pub).String(), PublicKey: pub, Endpoint: ci.Addr()}, node
}

func TestDiscoveryReporter(t *testing.T) {
	p, _ := discoveryPeer(t)
	link, err := discovery.URL(discovery.DefaultOrigin, p.PeerID)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	report := discoveryReporter(&out, link, true)
	failure := errors.New("transport details must stay private")
	report(failure)
	report(failure)
	if strings.Contains(out.String(), link) || strings.Contains(out.String(), failure.Error()) || strings.Count(out.String(), "retrying") != 1 {
		t.Fatal("published before confirmation, repeated the warning, or disclosed transport details")
	}
	out.Reset()
	report(nil)
	body := out.String()
	_, code, found := strings.Cut(body, link+"\n")
	if !found || strings.Contains(body, "\x1b") {
		t.Fatal("expected a plain-text discovery URL and QR code")
	}
	// Reconstruct both rows encoded by each terminal line, including the
	// quiet zone. A scanner sees these modules on a light background.
	want, err := qrcode.New(link, qrcode.Medium)
	if err != nil {
		t.Fatal(err)
	}
	bits := want.Bitmap()
	rows := strings.Split(strings.TrimSuffix(code, "\n"), "\n")
	if len(rows) != (len(bits)+1)/2 {
		t.Fatal("wrong terminal QR height")
	}
	for y, row := range rows {
		glyphs := []rune(row)
		if len(glyphs) != len(bits) {
			t.Fatal("wrong terminal QR width")
		}
		for x, ch := range glyphs {
			top := ch == '█' || ch == '▀'
			bottom := ch == '█' || ch == '▄'
			if !strings.ContainsRune(" ▀▄█", ch) || top != bits[2*y][x] || bottom != (2*y+1 < len(bits) && bits[2*y+1][x]) {
				t.Fatalf("incorrect module pair at %d,%d", x, y)
			}
		}
	}
	out.Reset()
	report(nil)
	if out.Len() != 0 {
		t.Fatal("successful heartbeat repeated the link")
	}
	report(failure)
	report(nil)
	if strings.Contains(out.String(), link) || !strings.Contains(out.String(), "refreshed") {
		t.Fatal("unexpected recovery message")
	}
	out.Reset()
	discoveryReporter(&out, link, false)(nil)
	if !strings.HasSuffix(out.String(), link+"\n") || strings.ContainsAny(out.String(), "█▀▄") {
		t.Fatal("--discover alone should print only a link")
	}
}

func TestDiscoveryReporterRateLimit(t *testing.T) {
	var out bytes.Buffer
	report := discoveryReporter(&out, "unverified", true)
	report(&discovery.RateLimitError{RetryAfter: 30 * time.Minute})
	if strings.Contains(out.String(), "unverified") || !strings.Contains(out.String(), "30m") {
		t.Fatal("expected a retry delay without an unverified QR code")
	}
}

func TestQRChecksKeys(t *testing.T) {
	p, node := discoveryPeer(t)
	pin := qrPin{p.PublicKey, transport.Keys(node)}
	if !pin.matches(p) {
		t.Fatal("rejected local server")
	}
	other, _ := discoveryPeer(t)
	if (qrPin{other.PublicKey, pin.keys}).matches(p) {
		t.Fatal("accepted another server")
	}
	ci, err := tailcat.ParseAddr(p.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	ci.ServerPublic.NodePublic = key.NewNode().Public()
	p.Endpoint = ci.Addr()
	if pin.matches(p) {
		t.Fatal("accepted a different WireGuard key")
	}
	ci.ServerPublic.NodePublic = node.Public()
	ci.ServerDiscoPublic = tailcat.DiscoPublicForNode(key.NewNode())
	p.Endpoint = ci.Addr()
	if pin.matches(p) {
		t.Fatal("accepted a different discovery key")
	}
	p.Endpoint = ""
	if pin.matches(p) {
		t.Fatal("accepted a peer without a route")
	}
}

func TestDiscoveryImportPinning(t *testing.T) {
	s := config.Store{Dir: t.TempDir()}
	p, _ := discoveryPeer(t)
	other, _ := discoveryPeer(t)
	load := func() (config.Peer, error) { return p, nil }
	if err := s.AddPeer("../bad", func() (config.Peer, error) {
		t.Fatal("contacted discovery before validating the alias")
		return config.Peer{}, nil
	}); err == nil {
		t.Fatal("accepted an invalid alias")
	}
	if err := s.AddPeer("paired", load); err != nil {
		t.Fatal(err)
	}
	if err := s.AddPeer("duplicate", load); err == nil {
		t.Fatal("accepted a duplicate identity")
	}
	if err := s.AddPeer("paired", func() (config.Peer, error) { return other, nil }); err == nil {
		t.Fatal("replaced an existing pin")
	}
	if got, err := s.Peer("paired"); err != nil || got.Name != "paired" || got.PeerID != p.PeerID || got.Endpoint != p.Endpoint {
		t.Fatal("saved peer does not match the chosen alias, identity, and endpoint")
	}
	pin, err := qrServer(t.Context(), storeOptions{dir: s.Dir}, "paired")
	if err != nil || !pin.matches(p) || pin.matches(other) {
		t.Fatal("QR lookup did not use the saved server keys")
	}
}

func TestDiscoveryCLIRejectsInvalidInputs(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct{ command, want string }{
		{"serve --discovery-url https://directory.example.test", "requires --discover or --qr"},
		{"peer add test http://directory.example.test/peer/short", "require HTTPS"},
		{"peer add test https://directory.example.test/peer/short", "HTTPS"},
		{"qr one two", "at most one"},
	} {
		args := append([]string{"--config", dir}, strings.Fields(tc.command)...)
		if err := run(t.Context(), args); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s returned %v, want %q", tc.command, err, tc.want)
		}
	}
	store := config.Store{Dir: dir}
	if peers, err := store.Peers(); err != nil || len(peers) != 0 {
		t.Fatalf("invalid requests left %d peers, %v", len(peers), err)
	}
}
