package config

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ekarulf/quantumcat/internal/protocol"
)

func TestWriteNewSizeLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "peers", "test.qpeer")
	// JSON quotes and the trailing newline add three bytes.
	value := strings.Repeat("x", MaxFile-3)
	if err := WriteNew(path, value+"x"); err == nil {
		t.Fatal("accepted oversized config")
	}
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatal("created a directory before checking the size")
	}
	if err := WriteNew(path, value); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := Read(path, &got, false); err != nil || got != value {
		t.Fatalf("could not read config at the size limit: %v", err)
	}
}

func TestPairingAndStorage(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	ctx := context.Background()
	if err := s.Init(ctx, "test", "software"); err != nil {
		t.Fatal(err)
	}
	if err := s.Init(ctx, "test", "software"); err == nil {
		t.Fatal("overwrote existing identity")
	}
	i, _, meta, close, err := s.Identity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer close()
	if meta.Version != IdentityVersion {
		t.Fatalf("identity version = %d, want %d", meta.Version, IdentityVersion)
	}
	pub, _ := i.PublicKey(ctx)
	// A remote descriptor can use a display name reserved by the local
	// filesystem. Only the chosen local alias becomes a filename.
	p := Peer{Version: PeerVersion, Name: "aux", PeerID: protocol.ID(pub).String(), PublicKey: pub}
	file := filepath.Join(t.TempDir(), "test.qpeer")
	if err = WriteNew(file, p); err != nil {
		t.Fatal(err)
	}
	if err = s.Add("../escape", file); err == nil {
		t.Fatal("accepted path traversal")
	}
	prompt, cancel := context.WithCancel(ctx)
	defer cancel()
	err = s.AddPeerContext(prompt, "test", func() (Peer, error) {
		cancel()
		return p, nil
	})
	if err != context.Canceled {
		t.Fatalf("canceled grant: %v", err)
	}
	if err = s.Add("test", file); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Peer("test"); err != nil || got.Name != "test" {
		t.Fatalf("paired descriptor under local alias: name = %q, err = %v", got.Name, err)
	}
	if err = s.Add("alias", file); err == nil {
		t.Fatal("accepted duplicate identity")
	}
	if err = s.Remove("test"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Peer("test"); err == nil {
		t.Fatal("revoked peer still authorized")
	}
	if _, err = os.Stat(filepath.Join(s.Dir, "peers", "test.qpeer.revoked")); err != nil {
		t.Fatal(err)
	}
}

func TestEmptyStoreDoesNotUseWorkingDirectory(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	s := Store{}
	if err := s.Init(t.Context(), "test", "software"); err == nil {
		t.Fatal("initialized an empty store path")
	}
	if _, err := s.Peers(); err == nil {
		t.Fatal("enumerated peers with an empty store path")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("working directory = %v, err = %v", entries, err)
	}
}

func TestOldIdentityVersionRequiresRegeneration(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	ctx := context.Background()
	if err := s.Init(ctx, "test", "software"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Dir, "identity.json")
	var legacy IdentityFile
	if err := Read(path, &legacy, true); err != nil {
		t.Fatal(err)
	}
	defer clear(legacy.Private)
	legacy.Version = IdentityVersion - 1
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := WriteNew(path, legacy); err != nil {
		t.Fatal(err)
	}
	_, _, _, _, err := s.Identity(ctx)
	if err == nil || !strings.Contains(err.Error(), "reinitialize and re-pair") {
		t.Fatalf("old identity error = %v", err)
	}
}
