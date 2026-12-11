package se

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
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

func TestDeleteProtectedHelperStageCleanup(t *testing.T) {
	source := filepath.Join(t.TempDir(), "qcat-se")
	writeVersionHelper(t, source, "v01")
	if out, err := exec.Command("/bin/chmod", "+a", "everyone deny delete", source).CombinedOutput(); err != nil {
		t.Fatalf("set source ACL: %v: %s", err, out)
	}
	t.Cleanup(func() {
		if out, err := exec.Command("/bin/chmod", "-N", source).CombinedOutput(); err != nil {
			t.Errorf("clear fixture ACL: %v: %s", err, out)
		}
	})
	sourceACL := func() []byte {
		t.Helper()
		out, err := exec.Command("/bin/ls", "-lde", source).CombinedOutput()
		if err != nil {
			t.Fatalf("read source ACL: %v: %s", err, out)
		}
		_, entries, _ := bytes.Cut(out, []byte("\n"))
		return entries
	}
	before := sourceACL()
	if !bytes.Contains(before, []byte(" deny delete\n")) {
		t.Fatalf("missing source ACL entry: %q", before)
	}
	f, err := os.Open(source)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	stage, cleanup, err := stageHelper(f)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Reclaim this test's private stage even if cleanup regresses.
		if _, err := os.Lstat(stage); err == nil {
			if out, err := exec.Command("/bin/chmod", "-N", stage).CombinedOutput(); err != nil {
				t.Errorf("clear staged fixture ACL: %v: %s", err, out)
			}
		}
		if err := os.RemoveAll(filepath.Dir(stage)); err != nil {
			t.Error(err)
		}
	})
	h, err := start(exec.Command(stage))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	version, err := h.Capabilities(ctx)
	h.Close()
	if err != nil || string(version) != "v01" {
		t.Errorf("staged helper build = %q, %v; want v01", version, err)
	}
	if err := cleanup(); err != nil {
		t.Errorf("clean up staged helper: %v", err)
	}
	if _, err := os.Stat(filepath.Dir(stage)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("staging directory survived cleanup: %s, %v", stage, err)
	}
	if after := sourceACL(); !bytes.Equal(before, after) {
		t.Errorf("source ACL changed from %q to %q", before, after)
	}
}

func TestPinnedHelperRequiresFirstInstalledLaunch(t *testing.T) {
	path := helperInstall(t)
	writeVersionHelper(t, path, "v01")
	open, release, err := pinHelper()
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if h, err := open(ctx); err == nil {
		h.Close()
		t.Fatal("started a staged helper before a successful installed launch")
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
