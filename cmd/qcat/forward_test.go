package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/control"
)

func TestForwardListenerOutput(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345}
	opts := clientOptions{udp: true, port: 53}
	var stdout, stderr strings.Builder
	if err := opts.reportListener(&stdout, &stderr, addr); err != nil {
		t.Fatal(err)
	}
	if stdout.Len() != 0 || stderr.String() != "Listening on UDP 127.0.0.1:12345 -> tunnel port 53\n" {
		t.Fatalf("stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
	opts.json = true
	r, w := io.Pipe()
	r.Close()
	defer w.Close()
	if err := opts.reportListener(w, io.Discard, addr); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("reporting to a closed pipe returned %v", err)
	}
}

// Each child must publish a usable control endpoint before writing its
// readiness line. Keep both UDP forwards running to catch port-zero collisions.
func TestForwardReadinessAndStdinLifetime(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS != "windows" {
		// Keep the control socket path below the platform limit.
		var err error
		dir, err = os.MkdirTemp("/tmp", "qcat-forward-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
	}
	connectEchoServer(t, config.Store{Dir: dir})
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	for i, network := range []string{"tcp", "udp", "udp"} {
		args := []string{"--config", dir, "forward", "--json", "--exit-on-stdin-close"}
		if network == "udp" {
			args = append(args, "--udp", "server", "0:53")
		} else {
			args = append(args, "server", "0:localhost:22")
		}
		cmd := exec.CommandContext(ctx, os.Args[0], args...)
		cmd.Env = append(os.Environ(), "QCAT_TEST_CLI=1")
		cmd.Stderr = os.Stderr
		stdin, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			stdin.Close()
			if err := cmd.Wait(); err != nil {
				t.Errorf("%s forward did not stop cleanly on stdin EOF: %v", network, err)
			}
		}()
		line, err := bufio.NewReader(stdout).ReadBytes('\n')
		if err != nil {
			t.Fatalf("%s readiness: %v", network, err)
		}
		var ready struct {
			Network string         `json:"network"`
			Address netip.AddrPort `json:"address"`
		}
		if err := json.Unmarshal(line, &ready); err != nil || ready.Network != network || !ready.Address.Addr().IsLoopback() || ready.Address.Port() == 0 {
			t.Fatalf("invalid %s readiness line: %s (%v)", network, line, err)
		}
		name := "forward-server"
		if network == "udp" {
			name = fmt.Sprintf("forward-udp-%d-server", ready.Address.Port())
		}
		status, err := control.Query(dir, "server", "status")
		if err != nil || len(status) != i+1 || status[name] == nil {
			t.Fatalf("expected %d active runtimes including %s, got %d (%v)", i+1, name, len(status), err)
		}
	}
}
