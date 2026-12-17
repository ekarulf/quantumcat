package main

import (
	"errors"
	"flag"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/control"
)

func TestAutomaticStoreSelection(t *testing.T) {
	// Do not actually open an installed Mac app in the unit test.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("QCAT_CONFIG_DIR", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("QCAT_USE_APP", "")
	if err := os.Unsetenv("QCAT_USE_APP"); err != nil {
		t.Fatal(err)
	}
	check := func(o storeOptions, want storeMode) {
		t.Helper()
		if got, err := o.mode(); err != nil || got != want {
			t.Fatalf("store mode = %v, %v, want %v", got, err, want)
		}
	}
	o := storeOptions{}
	if runtime.GOOS == "darwin" {
		check(o, automaticMode)
		if _, app, err := o.selection(t.Context(), true); app || err != nil {
			t.Fatalf("server inherited client preference: %t, %v", app, err)
		}
	} else {
		check(o, standaloneMode)
	}
	off := false
	check(storeOptions{app: &off}, standaloneMode)
	check(storeOptions{dir: t.TempDir()}, standaloneMode)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	check(o, standaloneMode)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("QCAT_CONFIG_DIR", t.TempDir())
	check(o, standaloneMode)
	t.Setenv("QCAT_CONFIG_DIR", "")
	t.Setenv("QCAT_USE_APP", "0")
	check(o, standaloneMode)
}

func TestStoreSelection(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("QCAT_CONFIG_DIR", dir)
	on, off := true, false
	for _, tc := range []struct {
		env          string
		options      storeOptions
		app, invalid bool
	}{
		{"1", storeOptions{}, true, false},
		{"0", storeOptions{app: &on}, true, false},
		{"1", storeOptions{app: &off}, false, false},
		{"0", storeOptions{}, false, false},
		{"1", storeOptions{dir: dir}, false, false},
		{"bad", storeOptions{dir: dir}, false, false},
		{"bad", storeOptions{}, false, true},
		{"", storeOptions{}, false, true},
	} {
		t.Setenv("QCAT_USE_APP", tc.env)
		mode, err := tc.options.mode()
		app := mode == appMode
		if tc.invalid || (tc.app && runtime.GOOS != "darwin") {
			if err == nil || app {
				t.Errorf("QCAT_USE_APP=%q: invalid selection accepted", tc.env)
			}
		} else if err != nil || app != tc.app {
			t.Errorf("QCAT_USE_APP=%q: got app=%t, err=%v; want app=%t", tc.env, app, err, tc.app)
		}
	}
	t.Setenv("QCAT_USE_APP", "1")
	s, err := (storeOptions{dir: dir}).open(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if local, ok := s.clientStore.(config.Store); !ok || local.Dir != dir || s.sessions != control.ForStore(dir, false) {
		t.Fatal("--config did not select the standalone store and runtime")
	}
}

func TestAppRuntimeIsolation(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("app mode requires macOS")
	}
	// macOS testing.TempDir paths can exceed the Unix socket length limit.
	dir, err := os.MkdirTemp("/tmp", "qcat-runtime-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	t.Setenv("QCAT_CONFIG_DIR", dir)
	// Keep all three listeners running so each command can independently
	// prove which of them receives a status or shutdown request.
	var server, standalone, app atomic.Bool
	start := func(sessions control.Directory, name, peer string, called *atomic.Bool) {
		t.Helper()
		close, err := sessions.StartPeer(t.Context(), name, peer, func() any {
			called.Store(true)
			return sessionStatus{}
		}, func() { called.Store(true) })
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(close)
	}
	start(control.ForStore(dir, false), "serve", "", &server)
	start(control.ForStore(dir, false), "forward-mini", "mini", &standalone)
	start(control.ForStore(dir, true), "forward-mini", "mini", &app)
	for _, tc := range []struct {
		env, command            string
		server, standalone, app bool
	}{
		{"0", "--app status", false, false, true},
		{"0", "--app down", false, false, true},
		{"0", "--app down serve", false, false, false},
		{"0", "--app down MiNi", false, false, true},
		{"0", "--app down FORWARD-MINI", false, false, false},
		{"0", "down MiNi", false, false, false},
		{"1", "down mini", false, false, true},
		{"1", "--app=false status", true, true, false},
		{"1", "--config " + dir + " down mini", false, true, false},
		{"0", "down", true, true, false},
	} {
		t.Setenv("QCAT_USE_APP", tc.env)
		if err := run(t.Context(), strings.Fields(tc.command)); err != nil {
			t.Fatalf("%s: %v", tc.command, err)
		}
		got := [3]bool{server.Swap(false), standalone.Swap(false), app.Swap(false)}
		if want := [3]bool{tc.server, tc.standalone, tc.app}; got != want {
			t.Errorf("%s: contacted [server, standalone, app] %v, want %v", tc.command, got, want)
		}
	}
}

func TestAppDoesNotAuthorizeServersOrEditPairings(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("QCAT_CONFIG_DIR", dir)
	want := "client-only"
	if runtime.GOOS != "darwin" {
		want = "requires macOS"
	}
	for _, command := range []string{"serve --tcp 22=localhost:22", "identity init --provider software", "peer add lab lab.qpeer", "peer remove lab"} {
		for _, explicit := range []bool{false, true} {
			t.Setenv("QCAT_USE_APP", "1")
			args := strings.Fields(command)
			if explicit {
				t.Setenv("QCAT_USE_APP", "0")
				args = append([]string{"--app"}, args...)
			}
			if err := run(t.Context(), args); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%v: got %v, want %q", args, err, want)
			}
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("app selection modified standalone configuration: %v (%v)", entries, err)
	}
}

func TestAppCLIFlagsAndRuntime(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("QCAT_CONFIG_DIR", dir)
	t.Setenv("QCAT_USE_APP", "invalid")
	if err := run(t.Context(), []string{"--app", "--config", dir, "peer", "list"}); err == nil || !strings.Contains(err.Error(), "--config") {
		t.Fatalf("expected conflicting flags, got %v", err)
	}
	if err := run(t.Context(), []string{"--app", "debug"}); err == nil || !strings.Contains(err.Error(), "--app identity show") {
		t.Fatalf("app debug should not probe the standalone helper: %v", err)
	}
	if err := run(t.Context(), []string{"version"}); err != nil {
		t.Fatalf("version should not depend on app configuration: %v", err)
	}
	for _, command := range []string{"identity show", "peer list", "peer show lab", "connect lab 22", "socks lab", "forward lab 0:localhost:22", "status", "down lab"} {
		if err := run(t.Context(), strings.Fields(command)); err == nil || !strings.Contains(err.Error(), "QCAT_USE_APP") {
			t.Errorf("%s: invalid environment did not fail closed: %v", command, err)
		}
	}
	for _, command := range []string{"identity init", "peer add", "connect", "serve"} {
		if err := run(t.Context(), strings.Fields("help "+command)); !errors.Is(err, flag.ErrHelp) {
			t.Errorf("help %s: %v", command, err)
		}
	}
	t.Setenv("QCAT_USE_APP", "1")
	for _, command := range []string{"status", "down lab"} {
		// Only query the empty temporary runtime, even without an installed app.
		err := run(t.Context(), strings.Fields(command))
		if runtime.GOOS != "darwin" {
			if err == nil || !strings.Contains(err.Error(), "requires macOS") {
				t.Errorf("%s did not reject app mode outside macOS: %v", command, err)
			}
		} else if err != nil {
			t.Errorf("%s: unexpected runtime selection: %v", command, err)
		}
	}
	help := usageFor("")
	if strings.Contains(help, "--app") != (runtime.GOOS == "darwin") || strings.Contains(usageFor("serve"), "--app") {
		t.Fatal("help advertised the wrong commands for --app")
	}
}
