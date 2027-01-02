package discovery

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestDiskMapCache(t *testing.T) {
	cache := diskMapCache(filepath.Join(t.TempDir(), "relay-maps"))
	url := "https://relay.example.org/derpmap.json"
	if _, _, _, ok := cache.Get(url); ok {
		t.Fatal("unexpected entry before first fetch")
	}
	for _, tag := range []string{`"initial"`, `W/"next"`} {
		data := []byte(`{"Regions":{}}`)
		if err := cache.Put(url, data, tag); err != nil {
			t.Fatal(err)
		}
		if err := cache.Put(url, make([]byte, maxRelayMap+1), ""); err == nil {
			t.Fatal("oversize write replaced the cached map")
		}
		got, etag, stored, ok := cache.Get(url)
		if !ok || !bytes.Equal(got, data) || etag != tag || stored.IsZero() {
			t.Fatal("cache did not preserve response, ETag and time together")
		}
	}
	if _, _, _, ok := cache.Get("https://other.example.org/derpmap.json"); ok {
		t.Fatal("shared map between different origins")
	}
	if err := os.WriteFile(cache.path(url), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, ok := cache.Get(url); ok {
		t.Fatal("accepted incomplete cache entry")
	}
}
