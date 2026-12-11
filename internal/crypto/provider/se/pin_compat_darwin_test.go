package se

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The installed native fixture receives no command-line arguments. Run the
// existing protocol stub when this test binary is launched as that helper.
func TestMain(m *testing.M) {
	if filepath.Base(os.Args[0]) == "qcat-se" && os.Getenv("QCAT_TEST_KEM_HELPER") == "1" {
		os.Args = append(os.Args, "-test.run=^TestKEMHelperChild$")
	}
	os.Exit(m.Run())
}

func helperInstall(t *testing.T) string {
	t.Helper()
	dir := canonical(t, t.TempDir())
	path := filepath.Join(dir, "qcat-se")
	t.Setenv("QCAT_ENCLAVE_HELPER", path)
	// Privileged launches find the helper next to qcat and ignore the override.
	oldExe := qcatExecutable
	qcatExecutable = filepath.Join(dir, "qcat")
	t.Cleanup(func() { qcatExecutable = oldExe })
	return path
}

// Include the installed helper's readiness reply as well as the KEM requests.
// Every success frame carries the same three-byte build marker.
func writeVersionHelper(t *testing.T, path, version string) {
	t.Helper()
	script := "#!/bin/sh\nfor reply in 1 2 3 4; do printf '\\000\\000\\000\\004\\000" + version + "'; done\nexec /bin/cat >/dev/null\n"
	if err := os.WriteFile(path, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
}

func openVersionIdentity(t *testing.T, ctx context.Context, want string) *Identity {
	t.Helper()
	id, err := OpenIdentity(ctx, []byte("reference"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(id.Close)
	version, err := id.PublicKey(ctx)
	if err != nil || string(version) != want {
		t.Errorf("identity helper build = %q, %v; want %q", version, err, want)
	}
	return id
}

func checkWorkerVersion(t *testing.T, ctx context.Context, id *Identity, want string) {
	t.Helper()
	k, err := id.NewKEM(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer k.Destroy()
	version, err := k.PublicKey(ctx)
	if err != nil || string(version) != want {
		t.Errorf("KEM worker build = %q, %v; want %q", version, err, want)
	}
}

func TestInstallRelativeHelperWrapper(t *testing.T) {
	path := helperInstall(t)
	writeVersionHelper(t, filepath.Join(filepath.Dir(path), "sibling"), "v01")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexec \"${0%/*}/sibling\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	t.Run("debug capabilities", func(t *testing.T) {
		h, err := Open()
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		version, err := h.Capabilities(ctx)
		if err != nil || string(version) != "v01" {
			t.Fatalf("debug helper build = %q, %v; want v01", version, err)
		}
	})
	t.Run("identity and KEM worker", func(t *testing.T) {
		id := openVersionIdentity(t, ctx, "v01")
		checkWorkerVersion(t, ctx, id, "v01")
	})
}

func TestPinnedHelperSurvivesInPlaceUpgrade(t *testing.T) {
	path := helperInstall(t)
	writeVersionHelper(t, path, "v01")
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	original := openVersionIdentity(t, ctx, "v01")
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	writeVersionHelper(t, path, "v02")
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("fixture must update the same installed inode: %v", err)
	}
	checkWorkerVersion(t, ctx, original, "v01")
	fresh := openVersionIdentity(t, ctx, "v02")
	checkWorkerVersion(t, ctx, fresh, "v02")
}

func TestExecuteOnlyNativeHelper(t *testing.T) {
	path := helperInstall(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	binary, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, binary, 0100); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(path); err == nil {
		f.Close()
		t.Skip("this user can read execute-only files")
	} else if !errors.Is(err, os.ErrPermission) {
		t.Fatal(err)
	}
	t.Setenv("QCAT_TEST_KEM_HELPER", "1")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// Verify that the OS can run this unreadable installation and that its
	// protocol responds before testing the identity's pinned launches.
	h, err := Open()
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	pub, err := h.PublicKey(ctx)
	if err != nil || string(pub) != "identity-public" {
		t.Fatalf("direct launch returned %q, %v", pub, err)
	}
	id := openVersionIdentity(t, ctx, "identity-public")
	key, err := id.NewKEM(ctx)
	if err != nil {
		t.Fatalf("launching installed execute-only worker: %v", err)
	}
	defer key.Destroy()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	// The first worker is checked out, so this requires a new launch.
	if another, err := id.NewKEM(ctx); err == nil {
		another.Destroy()
		t.Fatal("launched a new worker after the execute-only installation was removed")
	} else if !strings.Contains(err.Error(), path) {
		t.Fatalf("missing helper error should identify its installation: %v", err)
	}
}
