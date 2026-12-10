package config

import (
	"errors"
	"path/filepath"

	"github.com/ekarulf/quantumcat/internal/trust"
)

// Public peer keys are not confidential, but their integrity is authorization.
// Root-owned 0750 directories and 0640 files support a root-managed service.
func trustedPath(path string, directory bool) error {
	return trust.Path(path, directory)
}

func (s Store) checkStore() error {
	if s.Dir == "" {
		return errors.New("configuration directory unavailable; specify --config or QCAT_CONFIG_DIR")
	}
	path, err := filepath.Abs(s.Dir)
	if err != nil {
		return err
	}
	if err := trustedPath(path, true); err != nil {
		return err
	}
	return trust.Ancestors(path)
}

func (s Store) createStore() error {
	if s.Dir != "" {
		if err := mkdirPrivate(s.Dir); err != nil {
			return err
		}
	}
	return s.checkStore()
}

func (s Store) checkPeers() error {
	if err := s.checkStore(); err != nil {
		return err
	}
	return trustedPath(filepath.Join(s.Dir, "peers"), true)
}
