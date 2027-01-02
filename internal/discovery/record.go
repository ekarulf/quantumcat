// Package discovery publishes and verifies short-lived, owner-signed server
// routes. A discovery record never authorizes a client or grants relay access.
package discovery

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
	"tailscale.com/util/dnsname"
)

const (
	DefaultOrigin    = "https://discover.qcat.dev"
	signatureContext = "qcat-discovery-v1"
	lease            = 30 * 24 * time.Hour
	heartbeat        = time.Hour

	clockSkew = 30 * time.Second
	maxBody   = 12 << 10
)

var (
	errLink      = errors.New("expected a canonical HTTPS discovery link with a full peer ID")
	errRecord    = errors.New("invalid, expired or unauthenticated discovery record")
	errRoute     = errors.New("unsupported relay route: use the public Tailcat or qcat.dev map, or host discovery with your private map")
	errTemporary = errors.New("discovery service unavailable")
)

// URL takes an HTTPS origin and a complete qpeer: ID. Check the round trip
// because base32 decoders can accept aliases with nonzero padding bits.
func URL(origin, peerID string) (string, error) {
	id, err := protocol.ParseID(peerID)
	if err != nil || id.String() != peerID {
		return "", errLink
	}
	if !validOrigin(origin) {
		return "", errLink
	}
	return origin + "/peer/" + peerID[len("qpeer:"):], nil
}

func validOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.User != nil || origin != "https://"+u.Host ||
		u.Host == "" || u.Host != strings.ToLower(u.Host) || strings.HasSuffix(u.Host, ":") {
		return false
	}
	h := u.Hostname()
	if h == "" || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") || strings.ContainsAny(u.Host, "[]") || dnsname.ValidHostname(h) != nil ||
		net.ParseIP(h) != nil || !strings.Contains(h, ".") || strings.ContainsAny(h, "_%") {
		return false
	}
	if port := u.Port(); port != "" {
		v, err := strconv.ParseUint(port, 10, 16)
		if err != nil || v == 0 || v == 443 || strconv.FormatUint(v, 10) != port || h == "discover.qcat.dev" {
			return false
		}
	}
	return true
}

func parseLink(link string) (string, string, error) {
	origin, suffix, found := strings.Cut(link, "/peer/")
	if !found || len(suffix) != 52 {
		return "", "", errLink
	}
	id := "qpeer:" + suffix
	canonical, err := URL(origin, id)
	if err != nil || link != canonical {
		return "", "", errLink
	}
	return origin, id, nil
}

// The signed encoding is compact JSON in this field order. All variable
// strings use a closed ASCII grammar. Both implementations require a
// byte-for-byte round trip, including padded RFC 4648 base64 for byte slices.
type record struct {
	Version   int    `json:"v"`
	Origin    string `json:"origin"`
	Method    string `json:"method"`
	ID        string `json:"id"`
	PublicKey []byte `json:"publicKey"`
	Node      []byte `json:"node"`
	Disco     []byte `json:"disco"`
	Network   string `json:"network"`
	Region    int64  `json:"region"`
	Issued    int64  `json:"issued"`
	Expires   int64  `json:"expires"`
	Nonce     []byte `json:"nonce"`
}

type envelope struct {
	Record    record `json:"record"`
	Signature []byte `json:"signature"`
}

func (r record) sign(ctx context.Context, i provider.Identity) ([]byte, error) {
	msg, err := json.Marshal(r)
	if err != nil {
		return nil, errRecord
	}
	sig, err := i.Sign(ctx, signatureContext, msg)
	if err != nil {
		return nil, errors.New("could not sign discovery update")
	}
	if !r.validSignature(msg, sig) {
		return nil, errRecord
	}
	return json.Marshal(envelope{r, sig})
}

func (r record) validSignature(msg, sig []byte) bool {
	if len(r.PublicKey) != mldsa.MLDSA87PublicKeySize || len(sig) != mldsa.MLDSA87SignatureSize || protocol.ID(r.PublicKey).String() != r.ID {
		return false
	}
	k, err := mldsa.NewPublicKey(mldsa.MLDSA87(), r.PublicKey)
	return err == nil && mldsa.Verify(k, msg, sig, &mldsa.Options{Context: signatureContext}) == nil
}

func validTransportKey(b []byte) bool {
	if len(b) != 32 || b[31] >= 128 || (b[31] == 127 && b[0] >= 237 && bytes.Count(b[1:31], []byte{255}) == 30) {
		return false
	}
	// Check for low-order points with the standard library's ECDH validation.
	k, err := ecdh.X25519().NewPublicKey(b)
	if err != nil {
		return false
	}
	probe, err := ecdh.X25519().NewPrivateKey(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		return false
	}
	_, err = probe.ECDH(k)
	return err == nil
}

func decode(raw []byte, origin, id string, now time.Time) (record, error) {
	var e envelope
	if len(raw) > maxBody || json.Unmarshal(raw, &e) != nil {
		return record{}, errRecord
	}
	canonical, err := json.Marshal(e)
	r := e.Record
	if err != nil || !bytes.Equal(raw, canonical) || r.Version != 1 || r.Origin != origin || r.Method != "PUT" || r.ID != id ||
		r.Issued < now.Add(-lease).UnixMilli() || r.Issued > now.Add(clockSkew).UnixMilli() ||
		r.Expires != r.Issued+lease.Milliseconds() || r.Expires <= now.UnixMilli() ||
		len(r.Nonce) != 32 || r.Region <= 0 || r.Region > 2147483647 || mapURL(origin, r.Network) == "" ||
		!validTransportKey(r.Node) || !validTransportKey(r.Disco) || bytes.Equal(r.Node, r.Disco) {
		return record{}, errRecord
	}
	msg, err := json.Marshal(r)
	if err != nil || !r.validSignature(msg, e.Signature) {
		return record{}, errRecord
	}
	return r, nil
}

func mapURL(origin, network string) string {
	switch network {
	case "tailcat":
		return tailcat.DefaultDERPMapURL
	case "qcat":
		return "https://qcat.dev/derpmap.json"
	case "private":
		if origin != DefaultOrigin && validOrigin(origin) {
			return origin + "/derpmap.json"
		}
	}
	return ""
}

// Publication, pairing and refresh must agree on usable relay routes.
func regionOK(id tailcfg.DERPRegionID, reg *tailcfg.DERPRegion, private bool) bool {
	if reg == nil || reg.RegionID != id || id <= 0 || id > 2147483647 || len(reg.Nodes) == 0 || len(reg.Nodes) > 64 {
		return false
	}
	relay := false
	for _, n := range reg.Nodes {
		if n == nil || n.InsecureForTests || n.RegionID != id {
			return false
		}
		if n.STUNOnly {
			continue
		}
		if n.STUNTestIP != "" || !relayHost(n.HostName, private) ||
			!relayCert(n.CertName, private) ||
			!relayIP(n.IPv4, true, private) || !relayIP(n.IPv6, false, private) ||
			(n.IPv4 == "none" && n.IPv6 == "none") ||
			n.DERPPort < 0 || n.DERPPort > 65535 || n.STUNPort < -1 || n.STUNPort > 65535 {
			return false
		}
		relay = true
	}
	return relay
}

// There is deliberately no URL, destination IP, TLS override or Peer.Name in
// a registration. Recreate the endpoint from a separately trusted provider.
func (r record) peer(dm *tailcfg.DERPMap) (config.Peer, error) {
	region := dm.Regions[tailcfg.DERPRegionID(r.Region)]
	var c tailcat.ConnInfo
	if !regionOK(tailcfg.DERPRegionID(r.Region), region, r.Network == "private") || c.ServerPublic.UnmarshalBinary(r.Node) != nil || c.ServerDiscoPublic.UnmarshalBinary(r.Disco) != nil {
		return config.Peer{}, errRoute
	}
	c.Region = []*tailcfg.DERPRegion{region}
	ref := &config.RelayMap{Network: r.Network, Region: r.Region, Fetched: time.Now().Unix()}
	if r.Network == "private" {
		ref.Origin = r.Origin
	}
	p := config.Peer{
		Version: config.PeerVersion,
		Name:    "peer-" + strings.ToLower(strings.TrimPrefix(r.ID, "qpeer:")[:8]),
		PeerID:  r.ID, PublicKey: r.PublicKey, Endpoint: c.Addr(), Relay: ref,
	}
	if len(p.Endpoint) > config.MaxFile/2 || p.Validate() != nil {
		return config.Peer{}, errRecord
	}
	return p, nil
}
