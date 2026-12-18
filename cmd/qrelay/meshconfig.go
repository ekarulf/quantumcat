package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strconv"
	"strings"

	"tailscale.com/types/key"
)

// Mesh addresses are HTTPS authorities. Restrict them to DNS names with an
// optional port so the dialer always verifies the intended TLS server name.
func (c *config) loadMesh(dir string) error {
	if len(c.MeshPeers) == 0 && c.meshPSKFile == "" {
		return nil
	}
	if len(c.MeshPeers) == 0 || c.meshPSKFile == "" {
		return errors.New("mesh_peers and mesh_psk_file must be specified together")
	}
	seen := make(map[string]bool)
	for i, peer := range c.MeshPeers {
		host, port, explicit := strings.Cut(peer, ":")
		if !validHostname(host) || strings.EqualFold(host, c.Hostname) {
			return fmt.Errorf("mesh_peers[%d]: expected another relay's DNS hostname", i)
		}
		canonical := strings.ToLower(host)
		if explicit {
			n, err := strconv.ParseUint(port, 10, 16)
			if err != nil || n == 0 {
				return fmt.Errorf("mesh_peers[%d]: invalid port", i)
			}
			if n != 443 {
				canonical = net.JoinHostPort(canonical, strconv.Itoa(int(n)))
			}
		}
		if seen[canonical] {
			return fmt.Errorf("mesh_peers[%d]: duplicate relay", i)
		}
		seen[canonical] = true
		c.MeshPeers[i] = canonical
	}
	path := c.meshPSKFile
	// A key pasted in place of a filename must not appear in a path error.
	if _, err := key.ParseDERPMesh(path); err == nil {
		return errors.New("mesh_psk_file requires a path to a separate key file")
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	psk, err := readMeshPSK(path)
	if err != nil {
		return fmt.Errorf("mesh_psk_file: %w", err)
	}
	c.meshPSKFile = path
	c.MeshKey = psk
	return nil
}

func readMeshPSK(path string) (string, error) {
	b, err := readPrivate(path, 66)
	if err != nil {
		return "", err
	}
	defer clear(b)
	if line, ok := bytes.CutSuffix(b, []byte("\n")); ok {
		b = bytes.TrimSuffix(line, []byte("\r"))
	}
	s := string(b)
	k, err := key.ParseDERPMesh(s)
	if len(s) != 64 || err != nil || k.IsZero() {
		return "", errors.New("expected a nonzero 64-digit hexadecimal mesh key")
	}
	return s, nil
}
