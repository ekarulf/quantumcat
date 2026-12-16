package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if mode := os.Getenv("QCAT_TEST_MOSH_SSH"); mode != "" && len(os.Args) > 1 && os.Args[1] == "-n" {
		os.Exit(runFakeMoshSSH(mode, os.Args[1:]))
	}
	if os.Getenv("QCAT_MOSH_TEST_RESULT") != "" && strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe") == "mosh-client" {
		os.Args = append([]string{os.Args[0], "-test.run=^TestMoshClientProcess$", "--"}, os.Args[1:]...)
	}
	os.Exit(m.Run())
}

const testMoshKey = "ABCDEFGHIJKLMNOPQRSTUV"

func TestParseMoshConnect(t *testing.T) {
	good := "MOSH CONNECT 60001 " + testMoshKey
	for _, tc := range []struct {
		name, output string
		ok           bool
	}{
		{"plain", good + "\n", true},
		{"banner-crlf", "Welcome\r\n" + good + "\r\nserver detached\n", true},
		{"missing", "mosh-server: not found", false},
		{"duplicate", good + "\n" + good, false},
		{"wrong-port", "MOSH CONNECT 60002 " + testMoshKey, false},
		{"zero", "MOSH CONNECT 0 " + testMoshKey, false},
		{"overflow", "MOSH CONNECT 65536 " + testMoshKey, false},
		{"bad-key", "MOSH CONNECT 60001 malicious;$(command)", false},
		{"short-key", "MOSH CONNECT 60001 ABC", false},
		{"extra-field", good + " extra", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key, err := parseMoshConnect(tc.output, 60001)
			if tc.ok {
				if err != nil || key.key != testMoshKey || key.port != 60001 {
					t.Fatalf("valid bootstrap rejected: %v", err)
				}
			} else if err == nil || key != (moshSession{}) {
				t.Fatal("invalid bootstrap accepted")
			}
			if err != nil && strings.Contains(err.Error(), testMoshKey) {
				t.Fatal("error leaked session key")
			}
		})
	}
}

func TestMoshRemoteQuoting(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("executes a POSIX remote shell locally")
	}
	words := []string{"", "two words", "it's quoted", "$(exit 17)", "; exit 18", "line\nbreak"}
	quoted := make([]string, len(words))
	for i, word := range words {
		quoted[i] = shellWord(word)
	}
	out, err := exec.Command("/bin/sh", "-c", "printf '%s\\000' "+strings.Join(quoted, " ")).Output()
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != strings.Join(words, "\x00")+"\x00" {
		t.Fatal("shell quoting changed arguments")
	}
	command := moshServerCommand("/path with spaces/mosh-server", 60001, words)
	if !strings.HasPrefix(command, "'/path with spaces/mosh-server' 'new' '-i' '127.0.0.1' '-p' '60001'") {
		t.Fatal("remote bootstrap does not bind the requested loopback port")
	}
	if strings.Contains(moshServerCommand("mosh-server", 0, nil), "'-p'") {
		t.Fatal("automatic mode must leave remote port selection to mosh-server")
	}
}

func TestMoshServerDiscoveryPreservesArguments(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("executes a POSIX remote shell locally")
	}
	dir := t.TempDir()
	fake := filepath.Join(dir, "mosh-server")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\nprintf '%s\\000' \"$@\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	args := []string{"tmux", "two words", "it's quoted", "$(exit 42)"}
	cmd := exec.Command("/bin/sh", "-c", moshServerCommand("", 0, args))
	cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	want := append([]string{"new", "-i", "127.0.0.1", "-c", "256", "-l", "LANG=en_US.UTF-8", "--"}, args...)
	if string(out) != strings.Join(want, "\x00")+"\x00" {
		t.Fatal("discovery changed remote arguments or added a fixed port")
	}
}

// The test executable stands in for SSH without depending on a local shell.
func fakeMoshSSH(t *testing.T, mode string) string {
	t.Helper()
	t.Setenv("QCAT_TEST_MOSH_SSH", mode)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

func runFakeMoshSSH(mode string, args []string) int {
	if len(args) != 5 || args[0] != "-n" || args[1] != "-T" || args[2] != "--" {
		return 42
	}
	switch mode {
	case "oversized":
		fmt.Println(strings.Repeat("x", 65536))
		fmt.Println("MOSH CONNECT 60001 " + testMoshKey)
	case "error":
		fmt.Fprintln(os.Stderr, "MOSH CONNECT 60001 "+testMoshKey+"\nPermission denied (publickey).\nkey="+testMoshKey)
		return 255
	case "stall":
		time.Sleep(time.Minute)
		return 1
	case "fixed":
		if args[3] != "mini-qcat" {
			return 42
		}
		fmt.Println("banner\nMOSH CONNECT 60001 " + testMoshKey)
	default:
		if strings.Contains(args[4], "'-p'") {
			return 43
		}
		fmt.Println("MOSH CONNECT", mode, testMoshKey)
	}
	return 0
}

func TestMoshBootstrap(t *testing.T) {
	ssh := fakeMoshSSH(t, "fixed")
	key, err := bootstrapMosh(context.Background(), nil, ssh, "mini-qcat", "mosh-server", 60001, nil)
	if err != nil || key.key != testMoshKey || key.port != 60001 {
		t.Fatalf("bootstrap failed: %v", err)
	}
}

func TestMoshBootstrapFailureDoesNotLeakKey(t *testing.T) {
	ssh := fakeMoshSSH(t, "error")
	key, err := bootstrapMosh(context.Background(), nil, ssh, "mini", "mosh-server", 60001, nil)
	if err == nil || key != (moshSession{}) || strings.Contains(err.Error(), testMoshKey) {
		t.Fatal("failed SSH bootstrap accepted or leaked key")
	}
	if !strings.Contains(err.Error(), "Permission denied (publickey).") {
		t.Fatal("SSH diagnostic was hidden")
	}
}

func TestMoshDiagnosticBoundAndControlCharacters(t *testing.T) {
	d := moshDiagnostic("\x1b[31merror\r\nMOSH CONNECT 60001 " + testMoshKey + "\n" + strings.Repeat("x ", 5000))
	if strings.ContainsAny(d, "\x1b\r") || strings.Contains(d, testMoshKey) || len(d) > 4120 {
		t.Fatal("unsafe or unbounded diagnostic")
	}
}

func TestMoshBootstrapCancellation(t *testing.T) {
	ssh := fakeMoshSSH(t, "stall")
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := bootstrapMosh(ctx, nil, ssh, "mini", "mosh-server", 60001, nil); err == nil {
		t.Fatal("canceled bootstrap succeeded")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("bootstrap did not stop promptly")
	}
}

func TestMoshOutputBoundAndEnvironment(t *testing.T) {
	ssh := fakeMoshSSH(t, "oversized")
	if _, err := bootstrapMosh(t.Context(), nil, ssh, "mini", "mosh-server", 60001, nil); err == nil {
		t.Fatal("accepted SSH bootstrap output over 64 KiB")
	}
	if len(moshEnvironment([]string{"MOSH_KEY=old"}, "")) != 0 {
		t.Fatal("inherited Mosh key passed to a helper")
	}
	env := moshEnvironment([]string{"TERM=xterm", "MOSH_KEY=old", "MOSH_KEY=older", "MOSH_PREDICTION_DISPLAY=adaptive"}, testMoshKey)
	if strings.Join(env, "\n") != "TERM=xterm\nMOSH_PREDICTION_DISPLAY=adaptive\nMOSH_KEY="+testMoshKey {
		t.Fatal("session key not replaced or environment lost")
	}
}

func TestMoshRejectsBadOptionsBeforePeerLookup(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	for _, args := range [][]string{
		{}, {"--local-port", "-1", "mini"}, {"--server-port", "-1", "mini"},
		{"--tunnel-port", "65536", "mini"}, {"--ssh-host", "-oProxyCommand=bad", "mini"},
	} {
		if err := run(t.Context(), args); err == nil || errors.Is(err, exec.ErrNotFound) {
			t.Fatalf("did not validate %v before looking up qcat: %v", args, err)
		}
	}
}

func TestForwardPort(t *testing.T) {
	const ready = `{"network":"udp","address":"127.0.0.1:60001"}`
	for _, requested := range []int{0, 60001} {
		if got, err := forwardPort(strings.NewReader(ready+"\n"), requested); err != nil || got != "60001" {
			t.Fatalf("port %d: got %q (%v)", requested, got, err)
		}
	}
	if _, err := forwardPort(strings.NewReader(ready+"\n"), 60002); err == nil {
		t.Fatal("accepted the wrong fixed port")
	}
	for _, line := range []string{
		"", "not JSON", strings.Repeat(" ", 5000) + ready,
		`{"network":"tcp","address":"127.0.0.1:60002"}`,
		`{"network":"udp","address":"192.0.2.1:60002"}`,
		`{"network":"udp","address":"127.0.0.1:0"}`,
	} {
		if _, err := forwardPort(strings.NewReader(line+"\n"), 0); err == nil {
			t.Errorf("accepted unexpected forward address %q", line)
		}
	}
}
