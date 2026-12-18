package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	qconfig "github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/trust"
	"github.com/tailscale/tailcat"
	"go.yaml.in/yaml/v3"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/util/dnsname"
)

type config struct {
	RegistryURL       string
	RegistryTokenFile string
	registryToken     string
	Hostname          string
	Listen            string
	STUN              string
	StateDir          string
	PeersDir          string
	MapFile           string
	publicMap         []byte
	MeshPeers         []string
	MeshKey           string `json:"-" yaml:"-"`
	meshPSKFile       string
	Servers           []string
	Nodes             map[key.NodePublic]string
}

func loadConfig(path string) (*config, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := trust.Ancestors(path); err != nil {
		return nil, err
	}
	if err := trust.Path(path, false); err != nil {
		return nil, err
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r := &io.LimitedReader{R: f, N: qconfig.MaxFile + 1}
	cfg := &config{Listen: ":443", STUN: ":3478", PeersDir: "peers"}
	if err := cfg.decode(r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if r.N == 0 {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, qconfig.MaxFile)
	}
	if !validHostname(cfg.Hostname) {
		return nil, errors.New("hostname must be a DNS hostname")
	}
	for field, addr := range map[string]string{"listen": cfg.Listen, "stun": cfg.STUN} {
		host, port, err := net.SplitHostPort(addr)
		n, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || portErr != nil || n == 0 || (host != "" && net.ParseIP(host) == nil && !validHostname(host)) {
			return nil, fmt.Errorf("%s must be a host:port or :port with port 1–65535", field)
		}
	}
	for field, dir := range map[string]*string{"state_dir": &cfg.StateDir, "peers_dir": &cfg.PeersDir} {
		if strings.TrimSpace(*dir) == "" || strings.ContainsRune(*dir, 0) {
			return nil, fmt.Errorf("%s requires a directory path", field)
		}
		if !filepath.IsAbs(*dir) {
			*dir = filepath.Join(filepath.Dir(path), *dir)
		}
	}
	if cfg.MapFile != "" {
		if !filepath.IsAbs(cfg.MapFile) {
			cfg.MapFile = filepath.Join(filepath.Dir(path), cfg.MapFile)
		}
		if err := cfg.loadMap(); err != nil {
			return nil, fmt.Errorf("derp_map: %w", err)
		}
	}
	if err := cfg.loadMesh(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if err := cfg.loadNodes(); err != nil {
		return nil, err
	}
	if err := cfg.loadRegistry(filepath.Dir(path)); err != nil {
		return nil, err
	}
	if cfg.MeshKey != "" && strings.EqualFold(cfg.registryToken, cfg.MeshKey) {
		return nil, errors.New("mesh and registry require distinct keys")
	}
	return cfg, nil
}

func validHostname(host string) bool {
	_, err := netip.ParseAddr(host)
	return err != nil && host != "" && strings.Trim(host, ".") == host && dnsname.ValidHostname(host) == nil
}

// Read a single mapping of strings and lists of literal strings. Inspecting
// the nodes avoids YAML's implicit conversion of numbers or nulls to strings.
func (c *config) decode(r io.Reader) error {
	dec := yaml.NewDecoder(r)
	var doc yaml.Node
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("read YAML: %w", err)
	}
	if dec.Decode(new(yaml.Node)) != io.EOF {
		return errors.New("expected a single YAML document")
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return errors.New("expected a YAML mapping")
	}
	fields := map[string]*string{
		"hostname": &c.Hostname, "listen": &c.Listen, "stun": &c.STUN,
		"state_dir": &c.StateDir, "peers_dir": &c.PeersDir, "derp_map": &c.MapFile,
		"mesh_psk_file": &c.meshPSKFile,
		"registry_url":  &c.RegistryURL, "registry_token_file": &c.RegistryTokenFile,
	}
	seen := make(map[string]bool)
	for i := 0; i < len(root.Content); i += 2 {
		k, v := root.Content[i], root.Content[i+1]
		if k.Kind != yaml.ScalarNode || k.ShortTag() != "!!str" {
			return fmt.Errorf("line %d: expected a field name", k.Line)
		}
		if seen[k.Value] {
			return fmt.Errorf("line %d: duplicate field %q", k.Line, k.Value)
		}
		seen[k.Value] = true
		if k.Value == "servers" || k.Value == "mesh_peers" {
			dest := &c.Servers
			if k.Value == "mesh_peers" {
				dest = &c.MeshPeers
			}
			if v.Kind != yaml.SequenceNode || len(v.Content) == 0 {
				return fmt.Errorf("%s must be a nonempty list of strings", k.Value)
			}
			for _, item := range v.Content {
				if item.Kind != yaml.ScalarNode || item.ShortTag() != "!!str" {
					return fmt.Errorf("line %d: expected a string in %s", item.Line, k.Value)
				}
				*dest = append(*dest, item.Value)
			}
			continue
		}
		dest, ok := fields[k.Value]
		if !ok {
			return fmt.Errorf("line %d: unknown field %q", k.Line, k.Value)
		}
		if v.Kind != yaml.ScalarNode || v.ShortTag() != "!!str" {
			return fmt.Errorf("line %d: %s must be a string", v.Line, k.Value)
		}
		if k.Value == "mesh_psk_file" && (strings.TrimSpace(v.Value) == "" || strings.ContainsRune(v.Value, 0)) {
			return errors.New("mesh_psk_file requires a file path")
		}
		if (k.Value == "registry_url" || k.Value == "registry_token_file") && strings.TrimSpace(v.Value) == "" {
			return fmt.Errorf("line %d: empty %s", k.Line, k.Value)
		}
		*dest = v.Value
	}
	return nil
}

// A qpeer ID authenticates the identity key, but the transport key is
// supplied separately by the trusted local export. Never resolve it online.
func (c *config) loadNodes() error {
	if len(c.Servers) == 0 {
		return errors.New("servers must contain at least one qpeer ID")
	}
	found := make(map[string]bool, len(c.Servers))
	for i, id := range c.Servers {
		parsed, err := protocol.ParseID(id)
		if err != nil || parsed.String() != id {
			return fmt.Errorf("servers[%d]: expected a canonical qpeer ID", i)
		}
		if _, exists := found[id]; exists {
			return fmt.Errorf("duplicate server %s", id)
		}
		found[id] = false
	}
	if err := trust.Ancestors(c.PeersDir); err != nil {
		return err
	}
	if err := trust.Path(c.PeersDir, true); err != nil {
		return err
	}
	entries, err := os.ReadDir(c.PeersDir)
	if err != nil {
		return err
	}
	c.Nodes = make(map[key.NodePublic]string, len(found))
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".qpeer" {
			continue
		}
		path := filepath.Join(c.PeersDir, entry.Name())
		if err := trust.Path(path, false); err != nil {
			return err
		}
		var p qconfig.Peer
		if err := qconfig.Read(path, &p, false); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if err := p.Validate(); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		loaded, wanted := found[p.PeerID]
		if !wanted {
			continue
		}
		if loaded {
			return fmt.Errorf("%s: duplicate export for %s", path, p.PeerID)
		}
		if p.Endpoint == "" {
			return fmt.Errorf("%s: missing endpoint, use a qcat serve export", path)
		}
		addr, err := tailcat.ParseAddr(p.Endpoint)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		node := addr.ServerPublic.NodePublic
		if other, exists := c.Nodes[node]; exists {
			return fmt.Errorf("%s: ambiguous node key shared by %s and %s", path, other, p.PeerID)
		}
		c.Nodes[node] = p.PeerID
		found[p.PeerID] = true
	}
	for _, id := range c.Servers {
		if !found[id] {
			return fmt.Errorf("missing .qpeer export for %s in %s", id, c.PeersDir)
		}
	}
	return nil
}

// Publish only typed DERP data, never arbitrary file contents or the private
// relay configuration. Read once before opening listeners, including in -check.
func (c *config) loadMap() error {
	if err := trust.Ancestors(c.MapFile); err != nil {
		return err
	}
	if err := trust.Path(c.MapFile, false); err != nil {
		return err
	}
	var dm tailcfg.DERPMap
	if err := qconfig.Read(c.MapFile, &dm, false); err != nil {
		return err
	}
	if len(dm.Regions) == 0 {
		return errors.New("missing regions")
	}
	for id, r := range dm.Regions {
		if id <= 0 || r == nil || r.RegionID != id || len(r.Nodes) == 0 {
			return fmt.Errorf("invalid region %d", id)
		}
		for _, n := range r.Nodes {
			if n == nil || n.RegionID != id || n.HostName == "" || n.InsecureForTests {
				return fmt.Errorf("invalid or insecure relay in region %d", id)
			}
		}
	}
	data, err := json.Marshal(&dm)
	c.publicMap = data
	return err
}
