package discovery

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider"
	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
)

type client struct {
	http *http.Client
	now  func() time.Time
	maps *relayMaps
}

// RateLimitError describes a temporary pause requested by the directory.
type RateLimitError struct {
	RetryAfter time.Duration
	matching   bool
}

func (e *RateLimitError) Error() string {
	return "discovery rate limited, retrying in " + e.RetryAfter.String()
}

func rateLimit(res *http.Response) *RateLimitError {
	seconds, err := strconv.ParseUint(res.Header.Get("Retry-After"), 10, 32)
	if err != nil || seconds == 0 {
		seconds = 60
	}
	return &RateLimitError{RetryAfter: min(heartbeat, time.Duration(seconds)*time.Second)}
}

func newClient() client {
	return client{
		http: &http.Client{
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now:  time.Now,
		maps: &sharedRelayMaps,
	}
}

// Never follow redirects or return URL-bearing transport errors to service logs.
func (c client) request(ctx context.Context, method, link string, payload []byte) (*http.Response, error) {
	return c.requestETag(ctx, method, link, payload, "")
}

func (c client) requestETag(ctx context.Context, method, link string, payload []byte, etag string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, link, bytes.NewReader(payload))
	if err != nil {
		return nil, errLink
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.http.Do(req)
	if err != nil {
		return nil, errTemporary
	}
	return res, nil
}

func (c client) get(ctx context.Context, link string, limit int64) ([]byte, error) {
	res, err := c.request(ctx, "GET", link, nil)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	return readJSON(res, limit)
}

func readJSON(res *http.Response, limit int64) ([]byte, error) {
	if res.StatusCode == 404 {
		return nil, errors.New("no live discovery record")
	}
	if res.StatusCode != 200 {
		return nil, errTemporary
	}
	if typ, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type")); typ != "application/json" {
		return nil, errRecord
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errRecord
	}
	return b, nil
}

func (c client) relayMap(ctx context.Context, origin, network string) (*tailcfg.DERPMap, error) {
	url := mapURL(origin, network)
	if url == "" {
		return nil, errRoute
	}
	b, err := c.get(ctx, url, maxRelayMap)
	if err != nil {
		return nil, errTemporary
	}
	var dm tailcfg.DERPMap
	if json.Unmarshal(b, &dm) != nil || len(dm.Regions) == 0 {
		return nil, errTemporary
	}
	return &dm, nil
}

// Fetch checks the link, publication signature and current lease, then
// resolves the signed region against an operator map. Only call it for a
// discovery origin the user has explicitly chosen to trust.
func Fetch(ctx context.Context, link string) (config.Peer, error) {
	return newClient().fetch(ctx, link)
}

func (c client) fetch(ctx context.Context, link string) (config.Peer, error) {
	origin, id, err := parseLink(link)
	if err != nil {
		return config.Peer{}, err
	}
	raw, err := c.get(ctx, link, maxBody)
	if err != nil {
		return config.Peer{}, err
	}
	r, err := decode(raw, origin, id, c.now())
	if err != nil {
		return config.Peer{}, err
	}
	// Pair from a current map and keep its validator for later refreshes.
	dm, err := c.loadMap(ctx, origin, r.Network, tailcfg.DERPRegionID(r.Region), 0)
	if err != nil {
		return config.Peer{}, err
	}
	if c.now().UnixMilli() >= r.Expires {
		return config.Peer{}, errRecord
	}
	return r.peer(dm)
}

func (c client) describe(ctx context.Context, origin string, p config.Peer) (record, error) {
	if p.Endpoint == "" || p.Validate() != nil {
		return record{}, errRecord
	}
	ci, err := tailcat.ParseAddr(p.Endpoint)
	if err != nil || len(ci.Region) != 1 || ci.RegionID != 0 || len(ci.Region[0].Nodes) == 0 {
		return record{}, errRoute
	}
	node, _ := ci.ServerPublic.MarshalBinary()
	disco, _ := ci.ServerDiscoPublic.MarshalBinary()
	if !validTransportKey(node) || !validTransportKey(disco) || bytes.Equal(node, disco) {
		return record{}, errRecord
	}
	// Tailcat strips region IDs, names and codes in exported server addresses.
	// Match the complete serialized route, including order, IPs and TLS fields.
	networks := []string{"tailcat", "qcat"}
	if strings.HasSuffix(ci.Region[0].Nodes[0].HostName, ".relay.qcat.dev") {
		networks[0], networks[1] = networks[1], networks[0]
	}
	if origin != DefaultOrigin {
		networks = append([]string{"private"}, networks...)
	}
	unavailable := false
	for _, network := range networks {
		dm, err := c.relayMap(ctx, origin, network)
		if err != nil {
			unavailable = true
			continue
		}
		for id, reg := range dm.Regions {
			if !regionOK(id, reg, network == "private") {
				continue
			}
			candidate := ci
			candidate.Region = []*tailcfg.DERPRegion{reg}
			if candidate.Addr() == p.Endpoint {
				return record{
					Version: 1, Origin: origin, ID: p.PeerID, PublicKey: p.PublicKey,
					Node: node, Disco: disco, Network: network, Region: id.Int64(),
				}, nil
			}
		}
	}
	if unavailable {
		return record{}, errTemporary
	}
	return record{}, errRoute
}

func (c client) update(ctx context.Context, link string, ident provider.Identity, r record, withdraw string) (string, error) {
	head, err := c.request(ctx, "HEAD", link, nil)
	if err != nil {
		return "", err
	}
	head.Body.Close()
	if head.StatusCode == http.StatusTooManyRequests {
		return "", rateLimit(head)
	}
	if head.StatusCode != 204 {
		return "", errTemporary
	}
	current := head.Header.Get("Qcat-Current")
	// Do not withdraw a newer publication by a different process.
	if withdraw != "" && current != withdraw {
		return "", nil
	}
	nonce := head.Header.Get("Qcat-Nonce")
	r.Nonce, err = base64.StdEncoding.Strict().DecodeString(nonce)
	if err != nil || len(r.Nonce) != 32 || base64.StdEncoding.EncodeToString(r.Nonce) != nonce {
		return "", errRecord
	}
	r.Issued, err = strconv.ParseInt(head.Header.Get("Qcat-Issued"), 10, 64)
	now := c.now()
	if err != nil || r.Issued < now.Add(-clockSkew).UnixMilli() || r.Issued > now.Add(clockSkew).UnixMilli() {
		return "", errors.New("invalid discovery challenge time; check system clock")
	}
	r.Method = "PUT"
	r.Expires = r.Issued + lease.Milliseconds()
	if withdraw != "" {
		r.Method = "DELETE"
		r.Expires = r.Issued
	}
	signCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	raw, err := r.sign(signCtx, ident)
	cancel()
	if err != nil {
		if errors.Is(err, errRecord) {
			return "", err
		}
		return "", errTemporary
	}
	res, err := c.request(ctx, r.Method, link, raw)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 204:
		return nonce, nil
	case http.StatusTooManyRequests:
		limit := rateLimit(res)
		// A crash may have left our exact route online. Verify the previous
		// signed generation before showing its QR, without claiming the nonce.
		if withdraw == "" && current != "" {
			body, err := io.ReadAll(io.LimitReader(res.Body, maxBody+1))
			if err == nil && len(body) > 0 {
				old, err := decode(body, r.Origin, r.ID, c.now())
				limit.matching = err == nil && base64.StdEncoding.EncodeToString(old.Nonce) == current &&
					old.Network == r.Network && old.Region == r.Region && bytes.Equal(old.PublicKey, r.PublicKey) &&
					bytes.Equal(old.Node, r.Node) && bytes.Equal(old.Disco, r.Disco)
			}
		}
		return "", limit
	case 400, 401, 403, 413, 422:
		return "", errors.New("discovery rejected the signed route")
	default:
		return "", errTemporary
	}
}

// Run refreshes a server lease until cancellation. A nil report means the
// requested route is live. Transient registry failures never stop qcat serving.
func Run(ctx context.Context, origin string, ident provider.Identity, p config.Peer, report func(error)) error {
	return newClient().run(ctx, origin, ident, p, report)
}

func (c client) run(ctx context.Context, origin string, ident provider.Identity, p config.Peer, report func(error)) error {
	link, err := URL(origin, p.PeerID)
	if err != nil {
		return err
	}
	var r record
	var last string
	backoff := 5 * time.Second
	for ctx.Err() == nil {
		if r.ID == "" {
			r, err = c.describe(ctx, origin, p)
		}
		if r.ID != "" {
			var accepted string
			accepted, err = c.update(ctx, link, ident, r, "")
			if err == nil {
				last = accepted
			}
		}
		if ctx.Err() != nil {
			break
		}
		delay := heartbeat
		var limit *RateLimitError
		switch {
		case errors.As(err, &limit):
			delay = limit.RetryAfter
			if limit.matching {
				err = nil
			}
		case errors.Is(err, errTemporary):
			delay = min(backoff+rand.N(backoff/4), heartbeat)
			backoff = min(backoff*2, heartbeat)
		case err != nil:
			return err
		default:
			// An existing record has plenty of time left if a refresh fails.
			backoff = time.Minute
		}
		if report != nil {
			report(err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(delay):
		}
	}
	if last != "" {
		stop, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, _ = c.update(stop, link, ident, r, last)
	}
	return nil
}
