package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/transport"
	"tailscale.com/derp/derpserver"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/stun/stuntest"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/nettype"
)

func TestMain(m *testing.M) {
	envknob.Setenv("IN_TS_TEST", "true")
	netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	})
	// Run the real CLI in a child process so the test controls its stdin and
	// observes both stream EOF and command exit independently.
	if dir := os.Getenv("QCAT_TEST_CONNECT_CONFIG"); dir != "" {
		os.Args = []string{"qcat", "--config", dir, "connect", "server", "2222"}
		main()
		return
	}
	if os.Getenv("QCAT_TEST_CLI") == "1" {
		main()
		return
	}
	if mode := os.Getenv("QCAT_TEST_MOSH_SSH"); mode != "" && len(os.Args) > 1 && os.Args[1] == "-n" {
		os.Exit(runFakeMoshSSH(mode, os.Args[1:]))
	}
	if os.Getenv("QCAT_MOSH_TEST_RESULT") != "" && strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe") == "mosh-client" {
		os.Args = append([]string{os.Args[0], "-test.run=^TestMoshClientProcess$", "--"}, os.Args[1:]...)
	}
	os.Exit(m.Run())
}

func TestConnectStopsOnServerRevocation(t *testing.T) {
	for _, mutation := range []string{"remove", "replace"} {
		t.Run(mutation, func(t *testing.T) {
			store := config.Store{Dir: t.TempDir()}
			connectEchoServer(t, store)

			// Stage the replacement before connecting so it can be swapped in a
			// single rename. The guard has to detect the changed key itself.
			newDescriptor := filepath.Join(store.Dir, "replacement.qpeer")
			if mutation == "replace" {
				replacement, err := software.Generate()
				if err != nil {
					t.Fatal(err)
				}
				defer replacement.Destroy()
				peer, err := store.Peer("server")
				if err != nil {
					t.Fatal(err)
				}
				peer.PublicKey, err = replacement.PublicKey(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				peer.PeerID = protocol.ID(peer.PublicKey).String()
				if err := config.WriteNew(newDescriptor, peer); err != nil {
					t.Fatal(err)
				}
			}

			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0])
			// A global browser debugging setting must not capture the
			// CLI's TLS session secrets when it connects to the relay.
			keyLog := filepath.Join(t.TempDir(), "tls.keys")
			cmd.Env = append(os.Environ(), "QCAT_TEST_CONNECT_CONFIG="+store.Dir, "SSLKEYLOGFILE="+keyLog)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdin, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer stdin.Close()
			stdout, writer, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer stdout.Close()
			defer writer.Close()
			cmd.Stdout = writer
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			writer.Close()
			done := make(chan struct{})
			var waitErr error
			go func() { waitErr = cmd.Wait(); close(done) }()
			defer func() {
				cancel()
				<-done
				if t.Failed() {
					t.Logf("qcat stderr: %s", stderr.Bytes())
				}
			}()

			const message = "established connect stream\n"
			if _, err := io.WriteString(stdin, message); err != nil {
				t.Fatal(err)
			}
			echo := make([]byte, len(message))
			if _, err := io.ReadFull(stdout, echo); err != nil || string(echo) != message {
				t.Fatalf("connect echo = %q, %v", echo, err)
			}
			if _, err := os.Stat(keyLog); !os.IsNotExist(err) {
				t.Fatalf("expected no TLS key log, stat error = %v", err)
			}
			// Keep stdin open and the server echoing. Only the descriptor changes.
			deadline := time.Now().Add(clientTrustPollInterval + 2*time.Second)
			if mutation == "remove" {
				err = store.Remove("server")
			} else {
				err = os.Rename(newDescriptor, filepath.Join(store.Dir, "peers", "server.qpeer"))
			}
			if err != nil {
				t.Fatal(err)
			}
			// Anonymous pipes on Windows do not support file read deadlines.
			// Bound the wait independently of the child's process exit.
			streamEnd := make(chan error, 1)
			go func() {
				var one [1]byte
				_, err := io.ReadFull(stdout, one[:])
				streamEnd <- err
			}()
			select {
			case err := <-streamEnd:
				if err != io.EOF {
					t.Fatalf("expected EOF on revoked stream: %v", err)
				}
			case <-time.After(time.Until(deadline)):
				t.Fatal("revoked stream did not close within the poll bound")
			}
			select {
			case <-done:
				var exit *exec.ExitError
				if waitErr != nil && !(errors.As(waitErr, &exit) && exit.ExitCode() == 1) {
					t.Fatalf("qcat connect exited abnormally: %v", waitErr)
				}
			case <-time.After(time.Until(deadline)):
				t.Fatal("qcat connect did not exit within the poll bound")
			}
		})
	}
}

func connectEchoServer(t *testing.T, store config.Store) {
	t.Helper()
	ctx := t.Context()
	if err := store.Init(ctx, "client", "software"); err != nil {
		t.Fatal(err)
	}
	client, _, _, closeClient, err := store.Identity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer closeClient()
	clientKey, err := client.PublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	identity, err := software.Generate()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(identity.Destroy)
	pub, err := identity.PublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	relay := derpserver.New(key.NewNode(), t.Logf)
	httpRelay := httptest.NewTLSServer(derpserver.Handler(relay))
	t.Cleanup(func() { relay.Close(); httpRelay.Close() })
	stun, closeSTUN := stuntest.ServeWithPacketListener(t, nettype.Std{})
	t.Cleanup(closeSTUN)
	server := transport.Server(identity, pub, key.NewNode(), func(yield func(protocol.PeerID, []byte) bool) {
		yield(protocol.ID(clientKey), clientKey)
	})
	server.Region = &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "test", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		DERPPort: httpRelay.Listener.Addr().(*net.TCPAddr).Port, STUNPort: stun.Port, STUNTestIP: "127.0.0.1", InsecureForTests: true,
	}}}
	server.OnTCP = func(port uint16) func(net.Conn) {
		if port != 2222 {
			return nil
		}
		return func(c net.Conn) { defer c.Close(); io.Copy(c, c) }
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	peer := config.Peer{Version: config.PeerVersion, Name: "server", PublicKey: pub, PeerID: protocol.ID(pub).String(), Endpoint: server.TailcatAddr()}
	if err := config.WriteNew(filepath.Join(store.Dir, "peers", "server.qpeer"), peer); err != nil {
		t.Fatal(err)
	}
}
