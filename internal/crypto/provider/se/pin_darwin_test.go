package se

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestPinnedHelperSurvivesKegRemoval(t *testing.T) {
	keg := t.TempDir()
	path := filepath.Join(keg, "qcat-se")
	writeScript := func(label string) {
		t.Helper()
		// Write a helper protocol response. The shell must still be able to
		// open the staged script after the parent's Start has returned.
		script := "#!/bin/sh\nfor req in 1 2; do printf '\\000\\000\\000\\004\\000" + label + "'; done\nexec /bin/cat >/dev/null\n"
		if err := os.WriteFile(path, []byte(script), 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeScript("old")
	t.Setenv("QCAT_ENCLAVE_HELPER", path)
	// Root intentionally ignores the override. Give it a matching install.
	oldExe := qcatExecutable
	qcatExecutable = filepath.Join(canonical(t, keg), "qcat")
	t.Cleanup(func() { qcatExecutable = oldExe })
	open, release, err := pinHelper()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	check := func(staged bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		h, err := open(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		stage := h.cmd.Path
		if (stage != filepath.Join(canonical(t, keg), "qcat-se")) != staged {
			t.Fatalf("unexpected helper launch path %s", stage)
		}
		got, err := h.Capabilities(ctx)
		if err != nil || string(got) != "old" {
			t.Fatalf("pinned helper returned %q, %v", got, err)
		}
		// A worker can exit independently of Close. Done must only signal
		// completion once its private executable has been removed.
		if err := h.cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		select {
		case <-h.Done():
		case <-ctx.Done():
			t.Fatal("staged helper did not exit")
		}
		if staged {
			if _, err := os.Stat(filepath.Dir(stage)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("staged directory still present after Done: %s, %v", stage, err)
			}
		}
	}
	check(false)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	check(true)
	writeScript("new")
	check(true)
}

func TestLockedHelperStageCleanup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "qcat-se")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := unix.Chflags(path, unix.UF_IMMUTABLE); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Chflags(path, 0); err != nil {
			t.Error(err)
		}
	})
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	stage, release, err := stageHelper(f)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if _, err := os.Stat(filepath.Dir(stage)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("locked helper's staging directory survived release: %s, %v", stage, err)
		// Clean up the fixture even when production cleanup regresses.
		if err := unix.Chflags(stage, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Error(err)
		}
		if err := os.RemoveAll(filepath.Dir(stage)); err != nil {
			t.Error(err)
		}
	}
	var installed unix.Stat_t
	if err := unix.Stat(path, &installed); err != nil {
		t.Fatal(err)
	}
	if installed.Flags&unix.UF_IMMUTABLE == 0 {
		t.Error("staging cleared the installed helper's Locked flag")
	}
}

func TestPinnedHelperCopyPreservesQuarantine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "source")
	want := []byte("#!/bin/sh\nexit 0\n")
	if err := os.WriteFile(path, want, 0700); err != nil {
		t.Fatal(err)
	}
	const attr = "com.apple.quarantine"
	quarantine := []byte("0081;12345678;QCatPinTest;")
	if err := unix.Setxattr(path, attr, quarantine, 0); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	// Exercise the copy twice on an already unlinked
	// descriptor; both copies must start from the beginning of the file.
	for _, name := range []string{"first", "second"} {
		dst := filepath.Join(dir, name)
		if err := copyHelper(f, dst); err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(dst)
		if err != nil || info.Mode().Perm() != 0700 {
			t.Fatalf("unexpected staging permissions: %v, %v", info, err)
		}
		got, err := os.ReadFile(dst)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("copy contents %q, %v", got, err)
		}
		buf := make([]byte, len(quarantine))
		n, err := unix.Getxattr(dst, attr, buf)
		if err != nil || !bytes.Equal(buf[:n], quarantine) {
			t.Fatalf("quarantine attribute %q, %v", buf, err)
		}
	}
}
