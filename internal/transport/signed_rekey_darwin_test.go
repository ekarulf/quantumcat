//go:build darwin && !ios && qcat_signed_rekey

package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/proxy"
	"github.com/tailscale/tailcat"
)

func signedCheck(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// The launcher owns installation and restoration, even on timeout. The
// sandboxed host exchanges only public descriptors and test observations.
func signedHost(t *testing.T, path string) func(string) string {
	t.Helper()
	cmd := exec.Command(path, "--signed-rekey")
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	signedCheck(t, err)
	out, err := cmd.StdoutPipe()
	signedCheck(t, err)
	signedCheck(t, cmd.Start())
	kill := func() { cmd.Process.Kill() }
	t.Cleanup(func() {
		defer time.AfterFunc(5*time.Second, kill).Stop()
		in.Close() // EOF lets the host remove its temporary app-group directory.
		if err := cmd.Wait(); err != nil {
			t.Errorf("signed test host: %v", err)
		}
	})
	lines := bufio.NewScanner(out)
	lines.Buffer(nil, base64.StdEncoding.EncodedLen(config.MaxFile)+1)
	request := func(command string) string {
		t.Helper()
		defer time.AfterFunc(5*time.Second, kill).Stop()
		if command != "" {
			_, err := fmt.Fprintln(in, command)
			signedCheck(t, err)
		}
		if !lines.Scan() {
			signedCheck(t, lines.Err())
			t.Fatal("signed test host exited or timed out")
		}
		return lines.Text()
	}
	if request("") != "ready" {
		t.Fatal("signed test host unavailable")
	}
	return request
}

type signedStatus struct {
	PID, SYN, Native int
	Remote           netip.Addr
	Interface, Path  string
	Enclave          bool
	Handshake        float64
	LastRenewal      int64
}

func TestSignedRekey(t *testing.T) {
	path, service := os.Getenv("QCAT_SIGNED_HELPER"), os.Getenv("QCAT_SIGNED_SERVICE")
	if path == "" {
		t.Skip("requires the signed Mac test launcher")
	}
	if !filepath.IsAbs(path) || !regexp.MustCompile("(?i)^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$").MatchString(service) {
		t.Fatal("expected absolute helper path and VPN service UUID")
	}
	host := signedHost(t, path)
	read := func(command string, value any) {
		t.Helper()
		for deadline := time.Now().Add(12 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if response := host(command); response != "-" {
				data, err := base64.StdEncoding.DecodeString(response)
				signedCheck(t, err)
				signedCheck(t, json.Unmarshal(data, value))
				return
			}
		}
		t.Fatalf("no %s from signed provider", command)
	}
	run := func(name string, args ...string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, name, args...).Output()
		signedCheck(t, err)
		return strings.TrimSpace(string(out))
	}
	run("/usr/sbin/scutil", "--nc", "start", service)
	var client config.Peer
	read("client", &client)
	f := newSignedFixture(t, client)
	server, err := json.Marshal(f.server)
	signedCheck(t, err)
	if host("server "+base64.StdEncoding.EncodeToString(server)) != "ok" {
		t.Fatal("test server pin rejected")
	}
	ci, err := tailcat.ParseAddr(f.server.Endpoint)
	signedCheck(t, err)
	remote := tailcat.NodeAddress(ci.ServerPublic.NodePublic)
	var base signedStatus
	for until := time.Now().Add(16 * time.Second); time.Now().Before(until); time.Sleep(100 * time.Millisecond) {
		base = signedStatus{}
		read("status", &base)
		if base.Path == "direct" {
			break
		}
	}
	if base.PID <= 0 || !base.Enclave || base.Remote != remote || base.Path != "direct" || base.LastRenewal != 0 || !strings.HasPrefix(base.Interface, "utun") {
		t.Fatalf("invalid initial tunnel state: %+v", base)
	}
	checkRoute := func() {
		t.Helper()
		if run("/bin/ps", "-ww", "-p", strconv.Itoa(base.PID), "-o", "comm=") != "/Applications/QuantumCat.app/Contents/PlugIns/PacketTunnel.appex/Contents/MacOS/PacketTunnel" {
			t.Fatal("wrong packet provider process")
		}
		route := run("/sbin/route", "-n", "get", "-inet6", remote.String())
		if !strings.Contains(route+"\n", "interface: "+base.Interface+"\n") {
			t.Fatal("test peer route does not use the provider interface")
		}
	}
	checkRoute()
	open := func() net.Conn {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		conn, err := new(net.Dialer).DialContext(ctx, "tcp6", netip.AddrPortFrom(remote, 1).String())
		signedCheck(t, err)
		conn, err = proxy.Dial(ctx, conn, f.target)
		signedCheck(t, err)
		return conn
	}
	echo := func(conn net.Conn) {
		t.Helper()
		var sent, received [4096]byte
		rand.Read(sent[:])
		signedCheck(t, conn.SetDeadline(time.Now().Add(4*time.Second)))
		_, err := conn.Write(sent[:])
		signedCheck(t, err)
		_, err = io.ReadFull(conn, received[:])
		signedCheck(t, err)
		if !bytes.Equal(sent[:], received[:]) {
			t.Fatal("echo mismatch")
		}
	}
	stream := open()
	defer stream.Close()
	echo(stream)

	// Keep one ordinary TCP socket alive across automatic renewals. Never
	// request renewal or restart the tunnel to force progress.
	echoes := 0
	sample := func() signedStatus {
		t.Helper()
		echo(stream)
		echoes++
		time.Sleep(150 * time.Millisecond)
		var s signedStatus
		read("status", &s)
		if s.PID != base.PID || s.Remote != remote || s.Interface != base.Interface || !s.Enclave || s.Path != "direct" {
			t.Fatalf("lost signed direct path: %+v", s)
		}
		return s
	}
	prev := base
	var cutoff, firstOffline time.Time
	long := os.Getenv("QCAT_SIGNED_LONG") == "1"
	prelude := []string{"refuse", "drop", "healthy"}
	for i := 0; ; i++ {
		phase := "offline"
		if i < len(prelude) {
			phase = prelude[i]
		}
		f.begin(t, phase)
		start := time.Now()
		if phase == "offline" && cutoff.IsZero() {
			cutoff = start
		}
		var s signedStatus
		for {
			s = sample()
			if time.Since(start) > 33*time.Second {
				t.Fatalf("%s: missed scheduled renewal", phase)
			}
			if s.LastRenewal > prev.LastRenewal {
				break
			}
		}
		if time.Since(start) < 15*time.Second || s.SYN <= prev.SYN || s.Native <= prev.Native {
			t.Fatalf("%s: unexpected timer or missing native TCP attempt: %+v", phase, s)
		}
		f.verify(t)
		t.Logf("%s: verified renewal %d after %.1fs, native TCP opens %d", phase, i+1, time.Since(start).Seconds(), s.Native)
		prev = s
		if phase != "offline" {
			continue
		}
		if firstOffline.IsZero() {
			firstOffline = time.Now()
			continue
		}
		// Two offline renewals span the prior 35s lease. Long mode also
		// requires a renewal begun after all pre-outage traffic keys expire.
		if time.Since(cutoff) > 37*time.Second && (!long || start.Sub(firstOffline) > 180*time.Second && time.Since(firstOffline) >= 190*time.Second) {
			break
		}
	}
	// The WireGuard handshake can be observed later than the verified probe.
	threshold := float64(firstOffline.UnixMilli()) / 1000
	if long {
		threshold += 180
	}
	for until := time.Now().Add(4 * time.Second); prev.Handshake <= threshold && time.Now().Before(until); {
		prev = sample()
	}
	if prev.Handshake <= threshold {
		t.Fatal("no later WireGuard handshake during outage")
	}
	checkRoute()
	echo(stream)
	fresh := open()
	defer fresh.Close()
	echo(fresh)
	t.Logf("%d echoes, original and new sockets passed %.1fs after first verified offline renewal", echoes, time.Since(firstOffline).Seconds())
	// Distinguish success from a skipped test or an empty -test.run match.
	marker, err := os.OpenFile("signed-passed", os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	signedCheck(t, err)
	signedCheck(t, marker.Close())
}
