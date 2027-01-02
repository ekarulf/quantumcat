package discovery

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ekarulf/quantumcat/internal/trust"
	"github.com/tailscale/tailcat"
)

// Share public maps across short-lived commands (including SSH). A missing
// or read-only user cache is fine. No pairing or peer ID goes into this cache.
var relayMapCache tailcat.DERPMapCache = userMapCache()

func userMapCache() tailcat.DERPMapCache {
	dir, err := os.UserCacheDir()
	if err != nil || !filepath.IsAbs(dir) {
		return nil
	}
	return diskMapCache(filepath.Join(dir, "qcat", "relay-maps"))
}

type diskMapCache string

type mapEntry struct {
	Data []byte
	ETag string
}

func (d diskMapCache) path(url string) string {
	return filepath.Join(string(d), fmt.Sprintf("%x.json", sha256.Sum256([]byte(url))))
}

func (d diskMapCache) Get(url string) ([]byte, string, time.Time, bool) {
	path := d.path(url)
	if trust.Ancestors(path) != nil || trust.Path(path, false) != nil {
		return nil, "", time.Time{}, false
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "", time.Time{}, false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > 2<<20 {
		return nil, "", time.Time{}, false
	}
	var entry mapEntry
	data, err := io.ReadAll(io.LimitReader(f, 2<<20))
	if err != nil || json.Unmarshal(data, &entry) != nil || len(entry.Data) == 0 || len(entry.Data) > maxRelayMap || len(entry.ETag) > 4096 {
		return nil, "", time.Time{}, false
	}
	return entry.Data, entry.ETag, st.ModTime(), true
}

func (d diskMapCache) Put(url string, data []byte, etag string) error {
	if len(data) > maxRelayMap || len(etag) > 4096 {
		return errors.New("relay map cache entry too large")
	}
	if err := os.MkdirAll(string(d), 0700); err != nil {
		return err
	}
	if err := trust.Ancestors(string(d)); err != nil {
		return err
	}
	if err := trust.Path(string(d), true); err != nil {
		return err
	}
	// Publish the map and its validator together, even with concurrent SSH
	// processes. A partial write must never replace the last good map.
	f, err := os.CreateTemp(string(d), ".map-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(mapEntry{Data: data, ETag: etag})
	if closeErr := f.Close(); err != nil {
		return err
	} else if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), d.path(url))
}
