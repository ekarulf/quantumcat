package main

import (
	"context"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/proxy"
	"github.com/ekarulf/quantumcat/internal/transport"
	"tailscale.com/derp/derpserver"
	"tailscale.com/envknob"
	"tailscale.com/net/netcheck"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/filter"
)

// Substitute only SSH and mosh-client; exercise the real authenticated tunnel,
// framing, port mapping, ephemeral local binding, and teardown end to end.
func TestMoshSessionWithMockExecutables(t *testing.T) {
	bin := t.TempDir()
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	build := exec.CommandContext(t.Context(), "go", "build", "-mod=readonly", "-o", filepath.Join(bin, "qcat"+suffix), "../../cmd/qcat")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build qcat: %v\n%s", err, out)
	}

	t.Setenv("IN_TS_TEST", "true")
	envknob.SetenvForTest(t, "TS_DISABLE_PORTMAPPER", "true")
	t.Cleanup(netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
		return syncs.ClosedChan(), func() {}
	}))
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	relay := derpserver.New(key.NewNode(), t.Logf)
	httpRelay := httptest.NewTLSServer(derpserver.Handler(relay))
	defer httpRelay.Close()
	defer relay.Close()
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	echoDone := make(chan struct{})
	go func() {
		defer close(echoDone)
		var b [512]byte
		for {
			n, addr, err := echo.ReadFromUDP(b[:])
			if err != nil {
				return
			}
			echo.WriteToUDP(b[:n], addr)
		}
	}()
	defer func() { echo.Close(); <-echoDone }()
	// macOS Unix socket paths are limited to 104 bytes; testing.TempDir's
	// per-test prefix alone can exceed that before the runtime name is added.
	tempRoot := os.TempDir()
	if runtime.GOOS == "darwin" {
		tempRoot = "/tmp"
	}
	configDir, err := os.MkdirTemp(tempRoot, "qcat-mosh-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(configDir) })
	s := config.Store{Dir: configDir}
	if err := s.Init(ctx, "client", "software"); err != nil {
		t.Fatal(err)
	}
	ci, _, _, closeIdentity, err := s.Identity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer closeIdentity()
	cp, err := ci.PublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	si, err := software.Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer si.Destroy()
	sp, err := si.PublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	server := transport.Server(si, sp, key.NewNode(), func(yield func(protocol.PeerID, []byte) bool) { yield(protocol.ID(cp), cp) })
	server.Region = &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "test", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		DERPPort: httpRelay.Listener.Addr().(*net.TCPAddr).Port, STUNPort: -1, InsecureForTests: true,
	}}}
	remotePort := echo.LocalAddr().(*net.UDPAddr).Port
	server.OnUDP, err = proxy.UDPServices(ctx, map[uint16]string{uint16(remotePort): echo.LocalAddr().String()})
	if err != nil {
		t.Fatal(err)
	}
	server.ServedUDPPorts = []filter.PortRange{{First: uint16(remotePort), Last: uint16(remotePort)}}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	p := config.Peer{Version: config.PeerVersion, Name: "mini", PeerID: protocol.ID(sp).String(), PublicKey: sp, Endpoint: server.TailcatAddr()}
	if err := config.WriteNew(filepath.Join(s.Dir, "peers", "mini.qpeer"), p); err != nil {
		t.Fatal(err)
	}
	exe := fakeMoshSSH(t, strconv.Itoa(remotePort))
	for _, name := range []string{"ssh", "mosh-client"} {
		// Temp and build caches can live on different volumes on Windows.
		if err := copyTestExecutable(exe, filepath.Join(bin, name+suffix)); err != nil {
			t.Fatal(err)
		}
	}
	resultPath := filepath.Join(bin, "bound-address")
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("QCAT_MOSH_TEST_RESULT", resultPath)
	t.Setenv("QCAT_CONFIG_DIR", t.TempDir()) // Require --config to reach the qcat child.
	t.Setenv("QCAT_USE_APP", "1")            // --config must also override app mode.
	if err := run(ctx, []string{"--config", configDir, "mini"}); err != nil {
		t.Fatal(err)
	}
	bound, err := os.ReadFile(resultPath)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := net.ResolveUDPAddr("udp4", string(bound))
	if err != nil {
		t.Fatal(err)
	}
	rebound, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatalf("forwarder retained local socket after mosh-client exited: %v", err)
	}
	rebound.Close()
	if entries, err := os.ReadDir(filepath.Join(configDir, "run")); err != nil || len(entries) != 0 {
		t.Fatalf("forwarder did not clean up its control endpoint: %v, %v", entries, err)
	}

	// Check the reverse direction too. Stopping this peer with qcat down
	// must cancel the interactive client without waiting for it to exit.
	t.Setenv("QCAT_USE_APP", "0") // These qcat children bypass the wrapper's --config override.
	t.Setenv("QCAT_CONFIG_DIR", configDir)
	env := os.Environ()
	args := []string{"forward", "--udp", "--json", "--exit-on-stdin-close", "mini", "0:53"}
	err = withForward(ctx, "qcat", env, args, 0, func(clientCtx context.Context, _ string) error {
		down := exec.CommandContext(ctx, "qcat", "down", "mini")
		down.Env = env
		if out, err := down.CombinedOutput(); err != nil {
			t.Errorf("qcat down: %v (%s)", err, out)
			return err
		}
		select {
		case <-clientCtx.Done():
			return clientCtx.Err()
		case <-time.After(5 * time.Second):
			return context.DeadlineExceeded
		}
	})
	if err != nil || ctx.Err() != nil {
		t.Fatalf("qcat down failed to end the session: %v (context %v)", err, ctx.Err())
	}
}

func copyTestExecutable(src, dst string) error {
	if err := os.Link(src, dst); err == nil {
		return nil
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, data, 0700)
}

func TestMoshClientProcess(t *testing.T) {
	result := os.Getenv("QCAT_MOSH_TEST_RESULT")
	if result == "" {
		return
	}
	if os.Getenv("MOSH_KEY") != testMoshKey {
		t.Fatal("missing session key environment")
	}
	args := os.Args[len(os.Args)-2:]
	if args[0] != "127.0.0.1" {
		t.Fatal("client not bound to loopback")
	}
	addr := net.JoinHostPort(args[0], args[1])
	conn, err := net.Dial("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	for i := 0; i < 8; i++ {
		conn.SetDeadline(time.Now().Add(time.Second))
		if _, err := conn.Write([]byte("mosh-wrapper-test")); err != nil {
			t.Fatal(err)
		}
		var b [128]byte
		n, err := conn.Read(b[:])
		if err != nil {
			continue
		} // UDP loss while first handshake completes is fine.
		if string(b[:n]) != "mosh-wrapper-test" {
			t.Fatal("UDP payload changed")
		}
		if err := os.WriteFile(result, []byte(addr), 0600); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatal("forwarded UDP did not recover within eight attempts")
}
