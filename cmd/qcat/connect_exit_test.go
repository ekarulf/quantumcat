//go:build unix

package main

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/tailscale/tailcat"
)

// Use the CLI as a real subprocess and the same two-way proxy used by serve.
// The child exiting isn't enough: the forwarded service must also see EOF.
func TestConnectProxyExit(t *testing.T) {
	for _, mode := range []string{"hangup", "broken-stdout", "other-sigpipe", "server-eof", "stdin-eof"} {
		t.Run(mode, func(t *testing.T) {
			store := config.Store{Dir: t.TempDir()}
			service, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer service.Close()
			proxyDone := make(chan error, 1)
			connectTestServer(t, store, func(c net.Conn) {
				defer c.Close()
				out, err := net.DialTimeout("tcp4", service.Addr().String(), 3*time.Second)
				if err == nil {
					defer out.Close()
					tailcat.ProxyConns(c, out)
				}
				proxyDone <- err
			})
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0])
			cmd.Env = append(os.Environ(), "QCAT_TEST_CONNECT_CONFIG="+store.Dir)
			cmd.Stderr = os.Stderr
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close()
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				cancel()
				if cmd.ProcessState == nil {
					_ = cmd.Wait()
				}
			}()
			send := func(w io.Writer, s string) {
				t.Helper()
				if _, err := io.WriteString(w, s); err != nil {
					t.Fatal(err)
				}
			}
			expect := func(r io.Reader, s string) {
				t.Helper()
				b := make([]byte, len(s))
				if _, err := io.ReadFull(r, b); err != nil || string(b) != s {
					t.Fatalf("read %q, %v, want %q", b, err, s)
				}
			}
			send(in, "request")
			service.SetDeadline(time.Now().Add(10 * time.Second))
			target, err := service.AcceptTCP()
			if err != nil {
				t.Fatal(err)
			}
			defer target.Close()
			target.SetDeadline(time.Now().Add(5 * time.Second))
			expect(target, "request")
			send(target, "ready")
			expect(out, "ready")
			switch mode {
			case "hangup":
				if err := cmd.Process.Signal(syscall.SIGHUP); err != nil {
					t.Fatal(err)
				}
			case "broken-stdout":
				out.Close()
				send(target, "no reader")
			case "other-sigpipe":
				if err := cmd.Process.Signal(syscall.SIGPIPE); err != nil {
					t.Fatal(err)
				}
				send(in, "second request")
				expect(target, "second request")
				send(target, "still here")
				expect(out, "still here")
				in.Close()
			case "server-eof":
				if err := target.CloseWrite(); err != nil {
					t.Fatal(err)
				}
			case "stdin-eof":
				in.Close()
			}
			// Make a missing FIN visible instead of waiting for TCP keepalive.
			var b [1]byte
			if n, err := target.Read(b[:]); n != 0 || err != io.EOF {
				t.Fatalf("service did not receive EOF: %d, %v", n, err)
			}
			if mode == "stdin-eof" {
				send(target, "reply after EOF")
				expect(out, "reply after EOF")
			}
			target.Close()
			if err := cmd.Wait(); err != nil {
				if mode != "broken-stdout" || cmd.ProcessState.ExitCode() != 1 {
					t.Fatalf("unexpected proxy exit: %v", err)
				}
			}
			select {
			case err := <-proxyDone:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(7 * time.Second):
				t.Fatal("server proxy did not return")
			}
		})
	}
}
