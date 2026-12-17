package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWindowsConfigCLI(t *testing.T) {
	profile, local := t.TempDir(), t.TempDir()
	t.Setenv("USERPROFILE", profile)
	t.Setenv("LOCALAPPDATA", local)
	t.Setenv("QCAT_CONFIG_DIR", "")
	t.Setenv("QCAT_USE_APP", "0")
	runCLI := func(success bool, args ...string) string {
		t.Helper()
		cmd := exec.Command(os.Args[0], args...)
		cmd.Env = append(os.Environ(), "QCAT_TEST_CLI=1")
		out, err := cmd.CombinedOutput()
		if (err == nil) != success {
			t.Fatalf("qcat %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	current, legacy := filepath.Join(profile, ".config", "qcat"), filepath.Join(local, "qcat")
	pub := runCLI(true, "identity", "init", "--name", "laptop")
	if _, err := os.Stat(filepath.Join(current, "identity.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(legacy); !os.IsNotExist(err) {
		t.Fatalf("unexpected legacy store after initialization: %v", err)
	}
	if runCLI(true, "identity", "show") != pub {
		t.Fatal("identity changed across invocations")
	}
	old := runCLI(true, "--config", legacy, "identity", "init", "--name", "old")
	if msg := runCLI(false, "identity", "show"); !strings.Contains(msg, "--config") {
		t.Fatalf("missing disambiguation instructions: %s", msg)
	}
	runCLI(true, "version")
	runCLI(true, "help", "identity", "init")
	runCLI(true, "serve", "--verbose", "--help")
	runCLI(true, "identity", "init", "--name", "example", "-h")
	runCLI(true, "forward", "--udp", "--json", "--help")
	runCLI(true, "connect", "--verbose", "-h")
	if msg := runCLI(false, "identity", "init", "--name", "--help"); !strings.Contains(msg, "--config") {
		t.Fatalf("help as a flag value must still require a store: %s", msg)
	}
	t.Setenv("QCAT_CONFIG_DIR", legacy)
	if runCLI(true, "identity", "show") != old || runCLI(true, "--config", current, "identity", "show") != pub {
		t.Fatal("explicit directory did not take precedence over ambiguous defaults")
	}
	runCLI(false, "--config=", "identity", "show")
}
