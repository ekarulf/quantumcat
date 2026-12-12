package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStoreSelection(t *testing.T) {
	for _, tc := range []struct {
		preferred, legacy, want string
	}{
		{"missing", "missing", "preferred"},
		{"missing", "empty", "preferred"},
		{"empty", "identity", "legacy"},
		{"missing", "peers", "legacy"},
		{"identity", "empty", "preferred"},
		{"peers", "missing", "preferred"},
		{"identity", "peers", "error"},
		{"identity", "identity", "error"},
		{"broken directory", "identity", "error"},
		{"missing", "broken identity", "error"},
		{"identity", "broken peers", "error"},
	} {
		t.Run(tc.preferred+"+"+tc.legacy, func(t *testing.T) {
			base := t.TempDir()
			makeDir := func(path string) {
				t.Helper()
				if err := os.MkdirAll(path, 0700); err != nil {
					t.Fatal(err)
				}
			}
			makeFile := func(path string) {
				t.Helper()
				if err := os.WriteFile(path, nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			for name, kind := range map[string]string{"preferred": tc.preferred, "legacy": tc.legacy} {
				path := filepath.Join(base, name)
				switch kind {
				case "missing":
				case "empty":
					makeDir(path)
				case "identity":
					makeDir(path)
					makeFile(filepath.Join(path, "identity.json"))
				case "peers":
					makeDir(filepath.Join(path, "peers"))
					makeFile(filepath.Join(path, "peers", "test.qpeer.revoked"))
				case "broken directory":
					makeFile(path)
				case "broken identity":
					makeDir(filepath.Join(path, "identity.json"))
				case "broken peers":
					makeDir(path)
					makeFile(filepath.Join(path, "peers"))
				}
			}
			got, err := selectStore(filepath.Join(base, "preferred"), filepath.Join(base, "legacy"))
			if tc.want == "error" {
				if got != "" || err == nil || !strings.Contains(err.Error(), "--config") {
					t.Fatalf("expected error with override instructions, got %q, %v", got, err)
				}
			} else if err != nil || got != filepath.Join(base, tc.want) {
				t.Fatalf("selected %q, %v; want %s", got, err, tc.want)
			}
		})
	}
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "peers"), 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := selectStore(dir, dir); err != nil || got != dir {
		t.Fatalf("same directory: %q, %v", got, err)
	}
}
