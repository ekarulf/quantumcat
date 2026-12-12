package config

import (
	"fmt"
	"os"
	"path/filepath"
)

// Keep using a single existing Windows store. Never migrate keys or combine
// peer authorizations implicitly. Normal trust checks still apply on use.
func selectStore(preferred, legacy string) (string, error) {
	current, err := storeState(preferred)
	if err != nil {
		return "", fmt.Errorf("checking configuration: %w; specify --config DIR or QCAT_CONFIG_DIR", err)
	}
	old, err := storeState(legacy)
	if err != nil {
		return "", fmt.Errorf("checking configuration: %w; specify --config DIR or QCAT_CONFIG_DIR", err)
	}
	switch {
	case old == nil:
		return preferred, nil
	case current == nil:
		return legacy, nil
	case os.SameFile(current, old):
		return preferred, nil
	default:
		return "", fmt.Errorf("both %s and %s contain qcat state; choose one with --config DIR or QCAT_CONFIG_DIR", preferred, legacy)
	}
}

// An empty directory can be left by a failed init. A peers directory alone
// counts as state because peers can be added before creating an identity.
func storeState(dir string) (os.FileInfo, error) {
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	var state os.FileInfo
	for _, name := range []string{"identity.json", "peers"} {
		path := filepath.Join(dir, name)
		entry, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if name == "identity.json" && !entry.Mode().IsRegular() || name == "peers" && !entry.IsDir() {
			return nil, fmt.Errorf("unexpected file type at %s", path)
		}
		state = info
	}
	return state, nil
}
