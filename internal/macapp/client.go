// Package macapp adapts the Mac app's signed helper to the CLI client.
// It has no file-store fallback and cannot modify pairings or serve clients.
package macapp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/se"
)

type Client struct {
	ctx  context.Context
	app  *se.AppIdentity
	read func(context.Context, string) ([]byte, error)
}

func Default(ctx context.Context) (bool, error) {
	start, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return se.AppDefault(start)
}

// Open returns a nil client in automatic mode if standalone was selected.
func Open(ctx context.Context, automatic bool) (*Client, error) {
	start, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	app, err := se.OpenAppIdentity(start, automatic)
	if err != nil || app == nil {
		return nil, err
	}
	return &Client{ctx: ctx, app: app, read: app.ServerData}, nil
}

func (c *Client) Close() { c.app.Close() }

func (c *Client) Identity(ctx context.Context) (provider.Identity, provider.NewKEM, config.IdentityFile, func(), error) {
	// Client owns the helper for both signing and server trust checks.
	meta := config.IdentityFile{Name: "mac", Provider: "secure-enclave"}
	return c.app, c.app.NewKEM, meta, func() {}, ctx.Err()
}

func (c *Client) Peer(name string) (config.Peer, error) {
	var p config.Peer
	if err := config.CheckName(name); err != nil {
		return p, err
	}
	data, err := c.read(c.ctx, name)
	if err != nil {
		return p, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if !json.Valid(data) || decoder.Decode(&p) != nil || !strings.EqualFold(p.Name, name) || p.Endpoint == "" {
		return config.Peer{}, errors.New("unexpected Mac app server descriptor")
	}
	return p, p.Validate()
}

func (c *Client) Peers() ([]config.Peer, error) {
	data, err := c.read(c.ctx, "")
	if err != nil {
		return nil, err
	}
	var names []string
	if err := json.Unmarshal(data, &names); err != nil || names == nil {
		return nil, errors.New("invalid Mac app server list")
	}
	peers := make([]config.Peer, 0, len(names))
	seen := make(map[string]bool)
	for _, name := range names {
		p, err := c.Peer(name)
		if err != nil {
			return nil, err
		}
		if seen[p.PeerID] {
			return nil, errors.New("duplicate Mac app pairing")
		}
		seen[p.PeerID] = true
		peers = append(peers, p)
	}
	return peers, nil
}
