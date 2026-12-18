package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	randv2 "math/rand/v2"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	qconfig "github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"tailscale.com/types/key"
)

const (
	maxSnapshotSize  = 1 << 20
	maxRegistered    = 4096
	registryLifetime = 24 * time.Hour
)

type registration struct {
	ID   string         `json:"peer_id"`
	Node key.NodePublic `json:"node_key"`
}

type snapshot struct {
	Version  int            `json:"version"`
	Revision uint64         `json:"revision"`
	Servers  []registration `json:"servers"`
}

// Bind the validator and rollback floor to one endpoint. Never cache the token.
type registryCache struct {
	URL      string
	ETag     string
	Fetched  time.Time
	Snapshot snapshot
}

// A single goroutine owns the cache and the network client. Only the immutable
// set of validated transport keys crosses into the packet path.
type registry struct {
	cfg     *config
	policy  *policy
	client  *http.Client
	path    string
	cache   *registryCache
	contact time.Time
}

func newRegistry(cfg *config, p *policy) *registry {
	return &registry{
		cfg:    cfg,
		policy: p,
		client: &http.Client{
			Transport: &http.Transport{
				MaxResponseHeaderBytes: 32 << 10,
				DisableCompression:     true,
				IdleConnTimeout:        30 * time.Second,
			},
			Timeout:       10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		path: filepath.Join(cfg.StateDir, "registry.json"),
	}
}

func validETag(s string) bool {
	if len(s) < 3 || len(s) > 128 || s[0] != '"' || s[len(s)-1] != '"' {
		return false
	}
	for _, ch := range s[1 : len(s)-1] {
		if ch < 0x21 || ch > 0x7e || ch == '"' {
			return false
		}
	}
	return true
}

func (r *registry) validate(s snapshot) (map[key.NodePublic]bool, error) {
	if s.Version != 1 || s.Servers == nil || len(s.Servers) > maxRegistered || s.Revision > 1<<53-1 {
		return nil, errors.New("invalid snapshot header or size")
	}
	pins := make(map[string]bool, len(r.cfg.Nodes))
	for _, id := range r.cfg.Nodes {
		pins[id] = true
	}
	nodes := make(map[key.NodePublic]bool, len(s.Servers))
	var previous string
	for _, v := range s.Servers {
		id, err := protocol.ParseID(v.ID)
		_, duplicate := nodes[v.Node]
		if err != nil || id.String() != v.ID || previous >= v.ID || v.Node.IsZero() || duplicate {
			return nil, errors.New("invalid, duplicate or unsorted server")
		}
		previous = v.ID
		// Even a conflicting row participates in duplicate detection. Do not
		// let a single pin collision suppress unrelated changes or revocations.
		nodes[v.Node] = !pins[v.ID] && r.cfg.Nodes[v.Node] == ""
	}
	for k, allowed := range nodes {
		if !allowed {
			delete(nodes, k)
		}
	}
	return nodes, nil
}

func (r *registry) install(c *registryCache, nodes map[key.NodePublic]bool) {
	r.cache = c
	r.contact = c.Fetched
	r.policy.registry.Store(&nodes)
	log.Printf("registry revision=%d active=%d pinned_conflicts=%d", c.Snapshot.Revision, len(nodes), len(c.Snapshot.Servers)-len(nodes))
}

func (r *registry) restore(now time.Time) error {
	b, err := readPrivate(r.path, maxSnapshotSize)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return errors.New("unsafe or unreadable registry cache")
	}
	var c registryCache
	if json.Unmarshal(b, &c) != nil || c.URL != r.cfg.RegistryURL || !validETag(c.ETag) || c.Fetched.IsZero() {
		return errors.New("invalid registry cache or endpoint mismatch")
	}
	// Match qconfig.WriteNew's private format, including mandatory fields.
	canonical, err := json.MarshalIndent(c, "", "  ")
	if err != nil || !bytes.Equal(b, append(canonical, '\n')) {
		return errors.New("noncanonical registry cache")
	}
	nodes, err := r.validate(c.Snapshot)
	if err != nil {
		return err
	}
	r.cache = &c // retain the rollback floor even if the cache has expired
	if now.Before(c.Fetched) || now.Sub(c.Fetched) >= registryLifetime {
		return errors.New("stale registry cache")
	}
	r.install(&c, nodes)
	return nil
}

func (r *registry) save(c *registryCache) error {
	temp := r.path + "." + rand.Text()
	if err := qconfig.WriteNew(temp, c); err != nil {
		return err
	}
	if err := os.Rename(temp, r.path); err != nil {
		os.Remove(temp)
		return err
	}
	return nil
}

func (r *registry) expire(now time.Time) {
	if !r.contact.IsZero() && now.Sub(r.contact) >= registryLifetime {
		r.policy.registry.Store(nil)
		r.contact = time.Time{}
		log.Print("registry expired, only static pins remain")
	}
}

func (r *registry) refresh(ctx context.Context, now time.Time) error {
	r.expire(now)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.cfg.RegistryURL, nil)
	if err != nil {
		return errors.New("invalid registry URL")
	}
	req.Header.Set("Authorization", "Bearer "+r.cfg.registryToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Cache-Control", "no-cache")
	if !r.contact.IsZero() {
		req.Header.Set("If-None-Match", r.cache.ETag)
	}
	res, err := r.client.Do(req)
	if err != nil {
		return errors.New("registry request failed")
	}
	defer res.Body.Close()
	etag := res.Header.Get("ETag")
	if len(res.Header.Values("ETag")) > 1 {
		return errors.New("multiple validators")
	}
	switch res.StatusCode {
	case http.StatusNotModified:
		if r.contact.IsZero() || (etag != "" && etag != r.cache.ETag) {
			return errors.New("unexpected 304 or mismatched validator")
		}
		// No cache writes or policy swaps on a validated 304. A restart
		// conservatively uses the last full response as its freshness bound.
		r.contact = now
		return nil
	case http.StatusOK:
	default:
		return fmt.Errorf("registry returned HTTP %d", res.StatusCode)
	}
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || !validETag(etag) {
		return errors.New("expected application/json and a strong ETag")
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxSnapshotSize+1))
	if err != nil || len(body) > maxSnapshotSize {
		return errors.New("invalid registry response size")
	}
	var s snapshot
	if json.Unmarshal(body, &s) != nil {
		return errors.New("invalid registry JSON")
	}
	nodes, err := r.validate(s)
	if err != nil {
		return err
	}
	// The v1 feed has a fixed compact encoding. A round trip rejects duplicate
	// fields, unknown fields, missing revisions and noncanonical node keys.
	canonical, err := json.Marshal(s)
	if err != nil || !bytes.Equal(bytes.TrimSpace(body), canonical) {
		return errors.New("noncanonical registry JSON")
	}
	if r.cache != nil {
		old := r.cache.Snapshot
		same := s.Revision == old.Revision && slices.Equal(s.Servers, old.Servers)
		if !same && (s.Revision <= old.Revision || etag == r.cache.ETag) {
			return errors.New("registry revision rollback or reused validator")
		}
		if same && etag == r.cache.ETag && !r.contact.IsZero() {
			r.contact = now
			return nil
		}
	}
	c := &registryCache{r.cfg.RegistryURL, etag, now, s}
	if err := r.save(c); err != nil {
		return errors.New("cannot persist registry update")
	}
	r.install(c, nodes)
	return nil
}

func (r *registry) run(ctx context.Context) {
	defer r.client.CloseIdleConnections()
	if err := r.restore(time.Now()); err != nil {
		log.Printf("registry: %v", err)
	}
	for ctx.Err() == nil {
		if err := r.refresh(ctx, time.Now()); err != nil && ctx.Err() == nil {
			log.Printf("registry: %v", err)
		}
		r.expire(time.Now())
		wait := 55*time.Second + randv2.N(10*time.Second)
		if !r.contact.IsZero() {
			wait = min(wait, time.Until(r.contact.Add(registryLifetime)))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}
