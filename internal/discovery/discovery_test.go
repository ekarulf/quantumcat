package discovery

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func fixture(t *testing.T) (*software.Identity, record, *tailcfg.DERPMap) {
	t.Helper()
	priv, err := software.Generate()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(priv.Destroy)
	pub, _ := priv.PublicKey(t.Context())
	node := key.NewNode()
	a := tailcat.NodePublic{NodePublic: node.Public()}
	d := tailcat.DiscoPublicForNode(node)
	n, _ := a.MarshalBinary()
	disco, _ := d.MarshalBinary()
	nonce := make([]byte, 32)
	rand.Read(nonce)
	now := time.Now().UnixMilli()
	reg := &tailcfg.DERPRegion{RegionID: 903, Nodes: []*tailcfg.DERPNode{
		{Name: "a", HostName: "first.example.org", RegionID: 903, DERPPort: 443, STUNPort: 3478},
		{Name: "b", HostName: "second.example.org", RegionID: 903, DERPPort: 443, STUNPort: 3478},
	}}
	return priv, record{1, DefaultOrigin, "PUT", protocol.ID(pub).String(), pub, n, disco, "qcat", 903, now, now + lease.Milliseconds(), nonce}, &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{903: reg}}
}

func TestLink(t *testing.T) {
	_, r, _ := fixture(t)
	link, err := URL(DefaultOrigin, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	if a, b, err := parseLink(link); err != nil || a != DefaultOrigin || b != r.ID {
		t.Fatal("bad round trip")
	}
	for _, o := range []string{"http://example.org", "https://user@example.org", "https://localhost", "https://example.org/path", "https://example.org?query", "https://example.org#x", "https://example.org:0", "https://127.0.0.1", "https://example.org.", "https://discover.qcat.dev:443"} {
		if _, err := URL(o, r.ID); err == nil {
			t.Errorf("accepted %s", o)
		}
	}
	for _, bad := range []string{strings.ToLower(link), link[:len(link)-1] + "B", link + "/", link + "?", link + "#x", link + "\n", strings.Replace(link, "peer/", "peer/%41", 1)} {
		if _, _, err := parseLink(bad); err == nil {
			t.Error("accepted alternate spelling")
		}
	}
}

func TestSignedLease(t *testing.T) {
	priv, r, _ := fixture(t)
	now := time.UnixMilli(r.Issued)
	b, err := r.sign(t.Context(), priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decode(b, DefaultOrigin, r.ID, now); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{append(bytes.Clone(b), ' '), bytes.Replace(b, []byte("903,"), []byte("904,"), 1), bytes.Replace(b, []byte(`"v":1`), []byte(`"v":1,"v":1`), 1), make([]byte, maxBody+1)} {
		if _, err := decode(bad, DefaultOrigin, r.ID, now); err == nil {
			t.Error("noncanonical or tampered record")
		}
	}
	deadline := now.Add(30 * 24 * time.Hour)
	if _, err := decode(b, DefaultOrigin, r.ID, deadline.Add(-time.Millisecond)); err != nil {
		t.Fatal("record expired early", err)
	}
	for _, when := range []time.Time{deadline, now.Add(-clockSkew - time.Second)} {
		if _, err := decode(b, DefaultOrigin, r.ID, when); err == nil {
			t.Error("expired or future")
		}
	}
	if _, err := decode(b, "https://private.example.org", r.ID, now); err == nil {
		t.Error("origin confusion")
	}
	if _, err := decode(b, DefaultOrigin, protocol.ID(nil).String(), now); err == nil {
		t.Error("wrong peer")
	}
	for _, change := range []func(*record){
		func(r *record) { r.Node = make([]byte, 32) }, func(r *record) { r.Disco = r.Node }, func(r *record) { r.Expires++ },
		func(r *record) { r.Method = "DELETE" }, func(r *record) { r.Network = "private" }, func(r *record) { r.Nonce = nil },
	} {
		altered := r
		change(&altered)
		bad, err := altered.sign(t.Context(), priv)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := decode(bad, DefaultOrigin, r.ID, now); err == nil {
			t.Error("signed invalid input")
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func clientFor(f func(http.ResponseWriter, *http.Request)) client {
	c := newClient()
	c.maps = &relayMaps{}
	c.http.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		f(w, req)
		return w.Result(), nil
	})
	return c
}

func TestServerLifecycle(t *testing.T) {
	synctest.Test(t, testServerLifecycle)
}

func testServerLifecycle(t *testing.T) {
	priv, r, dm := fixture(t)
	link, _ := URL(DefaultOrigin, r.ID)
	p, err := r.peer(dm)
	if err != nil {
		t.Fatal(err)
	}
	p.Name = "local-sensitive-name"
	start := time.Now()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Hour)
	defer cancel()
	var live []byte
	var previous, challenge string
	var methods []string
	c := clientFor(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if req.URL.String() == mapURL(DefaultOrigin, "qcat") || req.URL.String() == tailcat.DefaultDERPMapURL {
			if req.URL.String() == tailcat.DefaultDERPMapURL {
				json.NewEncoder(w).Encode(tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{301: nil}})
				return
			}
			json.NewEncoder(w).Encode(dm)
			return
		}
		if req.URL.String() != link {
			t.Fatal("unknown destination")
		}
		methods = append(methods, req.Method)
		switch req.Method {
		case "HEAD":
			raw := make([]byte, 32)
			rand.Read(raw)
			challenge = base64.StdEncoding.EncodeToString(raw)
			w.Header().Set("Qcat-Issued", strconv.FormatInt(time.Now().UnixMilli(), 10))
			w.Header().Set("Qcat-Nonce", challenge)
			w.Header().Set("Qcat-Current", previous)
			w.WriteHeader(204)
		case "PUT", "DELETE":
			raw, _ := io.ReadAll(req.Body)
			var e envelope
			if json.Unmarshal(raw, &e) != nil || e.Record.Method != req.Method || base64.StdEncoding.EncodeToString(e.Record.Nonce) != challenge {
				t.Fatal("challenge binding")
			}
			msg, _ := json.Marshal(e.Record)
			if !e.Record.validSignature(msg, e.Signature) || bytes.Contains(raw, []byte(p.Name)) || bytes.Contains(raw, []byte("example.org")) {
				t.Fatal("signature or privacy")
			}
			previous = challenge
			live = raw
			if req.Method == "DELETE" {
				live = nil
			}
			w.WriteHeader(204)
		case "GET":
			w.Write(live)
		}
	})
	n := 0
	err = c.run(ctx, DefaultOrigin, priv, p, func(err error) {
		if err != nil {
			t.Fatal(err)
		}
		if elapsed := time.Since(start); elapsed != time.Duration(n)*time.Hour {
			t.Fatalf("publication %d at %v, expected immediate publication then hourly refreshes", n, elapsed)
		}
		n++
		got, err := c.fetch(ctx, link)
		if err != nil || got.PeerID != p.PeerID || got.Endpoint != p.Endpoint {
			t.Fatal("wrong descriptor", err)
		}
		if n == 2 {
			cancel()
		}
	})
	if err != nil || live != nil || strings.Join(methods, ",") != "HEAD,PUT,GET,HEAD,PUT,GET,HEAD,DELETE" {
		t.Fatal(methods, err)
	}
}

func TestDiscoveryOutageBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		priv, r, dm := fixture(t)
		p, err := r.peer(dm)
		if err != nil {
			t.Fatal(err)
		}
		c := clientFor(func(w http.ResponseWriter, req *http.Request) {
			if req.Method == "HEAD" {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(dm)
		})
		ctx, cancel := context.WithTimeout(t.Context(), 24*time.Hour)
		defer cancel()
		var attempts int
		err = c.run(ctx, DefaultOrigin, priv, p, func(err error) {
			if !errors.Is(err, errTemporary) {
				t.Fatal("expected temporary outage")
			}
			attempts++
			if attempts > 36 {
				t.Fatal("excessive retries during a day-long outage")
			}
		})
		if err != nil || attempts < 24 {
			t.Fatal("expected ongoing retries", attempts, err)
		}
	})
}

func TestNoUntrustedRoutesOrRedirects(t *testing.T) {
	_, r, dm := fixture(t)
	link, _ := URL(DefaultOrigin, r.ID)
	c := clientFor(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.String() != link {
			t.Fatal("followed redirect")
		}
		http.Redirect(w, req, "https://other.example.org/", 302)
	})
	if _, err := c.fetch(t.Context(), link); err == nil {
		t.Fatal("accepted redirect")
	}
	p, _ := r.peer(dm)
	dm.Regions[903].Nodes[0].CertName = "untrusted.example.org"
	c = clientFor(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(dm)
	})
	if _, err := c.describe(t.Context(), DefaultOrigin, p); !errors.Is(err, errRoute) {
		t.Fatal("TLS override", err)
	}
	if _, err := c.describe(t.Context(), DefaultOrigin, config.Peer{}); err == nil {
		t.Fatal("empty peer")
	}
}

func TestPrivateMapStaysOnChosenOrigin(t *testing.T) {
	const origin = "https://discover.example.org"
	key, r, dm := fixture(t)
	r.Network, r.Origin = "private", origin
	server, err := r.peer(dm)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := r.sign(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	link, err := URL(origin, r.ID)
	if err != nil {
		t.Fatal(err)
	}
	c := clientFor(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch req.URL.String() {
		case origin + "/derpmap.json":
			json.NewEncoder(w).Encode(dm)
		case link:
			w.Write(raw)
		default:
			t.Fatal("unexpected contact outside the selected directory")
		}
	})
	desc, err := c.describe(t.Context(), origin, server)
	if err != nil || desc.Network != "private" || desc.Region != r.Region {
		t.Fatal("private relay selection failed", err)
	}
	got, err := c.fetch(t.Context(), link)
	if err != nil || got.Endpoint != server.Endpoint || got.PeerID != server.PeerID {
		t.Fatal("private pairing failed", err)
	}
	if ref := got.Relay; ref == nil || ref.Network != "private" || ref.Origin != origin || ref.Region != r.Region {
		t.Fatal("missing private provider")
	}
}
