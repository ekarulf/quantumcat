//go:build darwin && !ios

package se

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/tailscale/tailcat"
	"tailscale.com/types/key"
)

// run-bridge.sh builds the real Swift helper with temporary storage in
// place of the App Group and Keychain. No installed app or VPN is used.
func TestAppBridge(t *testing.T) {
	helper := os.Getenv("QCAT_TEST_APP_HELPER")
	if helper == "" {
		t.Skip("run ios/Tests/run-bridge.sh to build the test helper")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	dir := t.TempDir()
	t.Setenv("QCAT_TEST_APP_DIRECTORY", dir)
	command := func(action string) *exec.Cmd {
		return exec.CommandContext(ctx, helper, os.Getenv("QCAT_TEST_APP_MODE"), action)
	}
	open := func(context.Context) (*Helper, error) { return start(command("--qcat-cli-helper-v1")) }
	developer := signingID{"ABCDEF1234", "dev.quantumcat.test"}
	record := filepath.Join(t.TempDir(), "cli-signer")
	source := func() *appSource { return &appSource{open: open, signer: developer, pin: record} }
	checkStandalone := func() {
		t.Helper()
		s := source()
		if selected, err := s.preferred(ctx); err != nil || selected || s.first != nil {
			t.Fatalf("expected standalone without a retained helper: %t, %v", selected, err)
		}
	}
	checkStandalone()
	preference := filepath.Join(dir, "cli.json")
	if err := os.WriteFile(preference, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := source().preferred(ctx); err == nil {
		t.Fatal("malformed preference silently fell back to standalone")
	}
	if err := os.Remove(preference); err != nil {
		t.Fatal(err)
	}
	signer, err := software.Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer signer.Destroy()
	public, _ := signer.PublicKey(ctx)
	serverPin := func(name string, pub []byte) []byte {
		t.Helper()
		node := key.NewNode()
		endpoint := tailcat.ConnInfo{ServerPublic: tailcat.NodePublic{NodePublic: node.Public()},
			ServerDiscoPublic: tailcat.DiscoPublicForNode(node), RegionID: 1}
		pin, err := json.Marshal(map[string]any{"Name": name, "Version": 1, "PeerID": protocol.ID(pub).String(),
			"PublicKey": pub, "Endpoint": endpoint.Addr()})
		if err != nil {
			t.Fatal(err)
		}
		return pin
	}
	pin := serverPin("Lab", public)
	prepare := func(root string) string {
		t.Helper()
		setup := command("--prepare")
		setup.Env = append(os.Environ(), "QCAT_TEST_APP_DIRECTORY="+root)
		setup.Stdin = bytes.NewReader(pin)
		out, err := setup.CombinedOutput()
		if err != nil {
			t.Fatalf("prepare: %v: %s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	original := prepare(dir)
	// A preference alone cannot grant access.
	if err := os.WriteFile(preference, []byte(`{"UseApp":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	denied := source()
	if selected, err := denied.preferred(ctx); !selected || err != nil {
		t.Fatalf("read preference before authorization: %t, %v", selected, err)
	}
	if id, err := denied.identity(ctx); err == nil {
		id.Close()
		t.Fatal("read the app key without permission")
	}
	if err := os.Remove(preference); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(record); !os.IsNotExist(err) {
		t.Fatal("denied helper set the trusted signer")
	}
	if err := command("--enable").Run(); err != nil {
		t.Fatal(err)
	}
	openApp := func() *AppIdentity {
		t.Helper()
		s := source()
		if selected, err := s.preferred(ctx); err != nil || !selected {
			t.Fatalf("app not selected after authorization: %v", err)
		}
		initial := s.first
		id, err := s.identity(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if id.helper != initial || s.first != nil {
			id.Close()
			t.Fatal("preference reader was not reused for authorization")
		}
		return id
	}
	app := openApp()
	defer app.Close()
	if data, err := os.ReadFile(record); err != nil || string(data) != developer.record() {
		t.Fatalf("missing or incorrect signer pin: %v", err)
	}
	pub, err := app.PublicKey(ctx)
	if err != nil || protocol.ID(pub).String() != original {
		t.Fatal("CLI and app identities differ")
	}
	if names, err := app.ServerData(ctx, ""); err != nil || string(names) != "[\"Lab\"]" {
		t.Fatalf("list: %s, %v", names, err)
	}
	// A lookup following a list must not rescan all pairings, even on
	// the first request for this name.
	unrelated := filepath.Join(dir, "server.qpeer")
	if err := os.WriteFile(unrelated, []byte("damaged legacy pin"), 0600); err != nil {
		t.Fatal(err)
	}
	var received struct{ PeerID string }
	if data, err := app.ServerData(ctx, "lab"); err != nil || json.Unmarshal(data, &received) != nil ||
		received.PeerID != protocol.ID(public).String() {
		t.Fatalf("lookup: %v", err)
	}
	if _, err := app.ServerData(ctx, "Lab"); err != nil {
		t.Fatalf("another broken pin interrupted the paired server: %v", err)
	}
	if err := os.Remove(unrelated); err != nil {
		t.Fatal(err)
	}
	pins, err := filepath.Glob(filepath.Join(dir, "server-*.qpeer"))
	if err != nil || len(pins) != 1 {
		t.Fatalf("unexpected test pins: %v, %v", pins, err)
	}
	if err := os.Rename(pins[0], pins[0]+".saved"); err != nil {
		t.Fatal(err)
	}
	if _, err := app.ServerData(ctx, "Lab"); err == nil {
		t.Fatal("returned a removed server from the name index")
	}
	if err := os.Rename(pins[0]+".saved", pins[0]); err != nil {
		t.Fatal(err)
	}
	// A Mac alias is local lookup metadata. It must not change the trusted
	// descriptor on disk, or leave a live helper following a stale name.
	savedPin, err := os.ReadFile(pins[0])
	if err != nil {
		t.Fatal(err)
	}
	setAlias := func(name string) {
		t.Helper()
		cmd := command("--set-alias")
		cmd.Stdin = strings.NewReader(name)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("set alias: %v: %s", err, out)
		}
		if data, err := os.ReadFile(pins[0]); err != nil || !bytes.Equal(data, savedPin) {
			t.Fatal("changing an alias rewrote the server pin")
		}
	}
	if _, err := app.ServerData(ctx, "Lab"); err != nil {
		t.Fatal(err)
	}
	setAlias("My-Lab")
	if _, err := app.ServerData(ctx, "Lab"); err == nil {
		t.Fatal("an old name index ignored a local alias")
	}
	other := bytes.Clone(public)
	other[0] ^= 1
	if err := os.WriteFile(unrelated, serverPin("MY-Lab", other), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := app.ServerData(ctx, ""); err == nil {
		t.Fatal("a local alias shadowed another server's name")
	}
	if err := os.Remove(unrelated); err != nil {
		t.Fatal(err)
	}
	if names, err := app.ServerData(ctx, ""); err != nil || string(names) != `["my-lab"]` {
		t.Fatalf("aliased list: %s, %v", names, err)
	}
	want := bytes.Replace(savedPin, []byte(`"Name":"Lab"`), []byte(`"Name":"my-lab"`), 1)
	if data, err := app.ServerData(ctx, "mY-lAB"); err != nil || bytes.Equal(want, savedPin) || !bytes.Equal(data, want) {
		t.Fatalf("alias lookup must change only the canonical Name field: %v", err)
	}
	setAlias("")
	if _, err := app.ServerData(ctx, "my-lab"); err == nil {
		t.Fatal("removed alias remained available through the old helper")
	}
	if data, err := app.ServerData(ctx, "LAB"); err != nil || !bytes.Equal(data, savedPin) {
		t.Fatalf("clearing alias did not restore the original descriptor: %v", err)
	}
	if _, err := app.Sign(ctx, protocol.ServerContext, []byte("anything")); err == nil {
		t.Fatal("allowed a server signature")
	}
	local := protocol.Keys{WG: [32]byte{1}, Disco: [32]byte{2}}
	remote := protocol.Keys{WG: [32]byte{3}, Disco: [32]byte{4}}
	server := &protocol.Server{Identity: signer, Public: public, Keys: remote,
		Authorized: func(yield func(protocol.PeerID, []byte) bool) { yield(protocol.ID(pub), pub) }}
	defer server.Close()
	if c, _, err := protocol.NewClient(ctx, app, app.NewKEM, other, local, remote, time.Now()); err == nil {
		c.Close()
		t.Fatal("signed a hello for an unpaired server")
	}
	c, hello, err := protocol.NewClient(ctx, app, app.NewKEM, public, local, remote, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	reply, _ := server.Handle(ctx, local.WG, hello, time.Now())
	psk, finish, err := c.Complete(ctx, reply)
	if err != nil {
		t.Fatal(err)
	}
	ack, session := server.Handle(ctx, local.WG, finish, time.Now())
	if session == nil || session.PSK != psk || !c.Accepted(ack) {
		t.Fatal("Mac app helper did not complete the CLI handshake")
	}
	session.Installed(true)
	if err := command("--disable").Run(); err != nil {
		t.Fatal(err)
	}
	checkStandalone()
	if _, err := app.ServerData(ctx, "Lab"); err == nil {
		t.Fatal("an existing helper retained access after revocation")
	}

	// Leave the original grant in place while the identity disappears
	// and is replaced. Each helper has already opened the original key.
	if err := command("--enable").Run(); err != nil {
		t.Fatal(err)
	}
	poll, signing := openApp(), openApp()
	defer poll.Close()
	defer signing.Close()
	if _, err := poll.ServerData(ctx, "Lab"); err != nil {
		t.Fatal(err)
	}
	replacement := t.TempDir()
	if prepare(replacement) == original {
		t.Fatal("replacement fixture has the same identity")
	}
	ref := filepath.Join("DebugIdentity", "ml-dsa-87.key")
	if os.Getenv("QCAT_TEST_APP_MODE") == "--enclave" {
		ref = "enclave.ref"
	}
	saved := filepath.Join(dir, ref)
	if err := os.Rename(saved, saved+".old"); err != nil {
		t.Fatal(err)
	}
	if _, err := poll.ServerData(ctx, "Lab"); err == nil {
		t.Fatal("retained access after the Mac identity was removed")
	}
	if err := os.Rename(filepath.Join(replacement, ref), saved); err != nil {
		t.Fatal(err)
	}
	// Use an independent KEM so the request reaches the stale signer.
	if c, _, err := protocol.NewClient(ctx, signing, software.NewKEM, public, local, remote, time.Now()); err == nil {
		c.Close()
		t.Fatal("signed a client hello after the Mac identity was replaced")
	}
}
