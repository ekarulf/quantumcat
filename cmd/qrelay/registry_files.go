package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ekarulf/quantumcat/internal/trust"
)

func (c *config) loadRegistry(base string) error {
	if c.RegistryURL == "" && c.RegistryTokenFile == "" {
		return nil
	}
	if c.RegistryURL == "" || c.RegistryTokenFile == "" {
		return errors.New("registry_url and registry_token_file must be set together")
	}
	u, err := url.Parse(c.RegistryURL)
	if err != nil || len(c.RegistryURL) > 2048 || u.Scheme != "https" || !validHostname(u.Hostname()) ||
		u.User != nil || strings.ContainsAny(c.RegistryURL, "?#") || strings.HasSuffix(u.Host, ":") {
		return errors.New("registry_url must be an HTTPS URL with a DNS name and no credentials, query or fragment")
	}
	if u.Port() != "" {
		if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
			return errors.New("registry_url requires a valid HTTPS port")
		}
	}
	// A token pasted into the file field must not reach a path error.
	if raw := strings.TrimSpace(c.RegistryTokenFile); len(raw) == 64 {
		if _, err := hex.DecodeString(raw); err == nil {
			return errors.New("registry_token_file requires a path to a separate token file")
		}
	}
	if !filepath.IsAbs(c.RegistryTokenFile) {
		c.RegistryTokenFile = filepath.Join(base, c.RegistryTokenFile)
	}
	b, err := readPrivate(c.RegistryTokenFile, 65)
	if err != nil {
		return fmt.Errorf("registry_token_file: %w", err)
	}
	defer clear(b)
	token := string(bytes.TrimSuffix(b, []byte("\n")))
	if _, err := hex.DecodeString(token); err != nil || len(token) != 64 || strings.ToLower(token) != token {
		return errors.New("registry_token_file requires one 64-character lowercase hex token")
	}
	c.registryToken = token
	return nil
}

func readPrivate(path string, limit int64) ([]byte, error) {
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
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	cur, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(st, cur) {
		return nil, errors.New("expected a regular file")
	}
	if err := checkPrivate(f, st); err != nil {
		return nil, err
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("private file too large")
	}
	return b, nil
}
