//go:build darwin && !ios

package se

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestParseSigner(t *testing.T) {
	const fields = "Identifier=dev.quantumcat.mac\nTeamIdentifier=ABCDEF1234\n"
	want := signingID{"ABCDEF1234", "dev.quantumcat.mac"}
	for _, hash := range []string{"old", "new"} {
		if got, err := parseSigner("Executable=/Applications/QuantumCat.app\n" + fields + "CDHash=" + hash); err != nil || got != want {
			t.Fatalf("signer changed across builds: %v, %v", got, err)
		}
	}
	for _, bad := range []string{
		"Identifier=dev.quantumcat.mac\n",
		"Identifier=dev.quantumcat.mac\nTeamIdentifier=not set",
		"Identifier=app\" or true\nTeamIdentifier=ABCDEF1234",
		fields + "TeamIdentifier=AAAABBBB99", fields + "Identifier=another",
	} {
		if _, err := parseSigner(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestSignerPin(t *testing.T) {
	pin := filepath.Join(t.TempDir(), "QuantumCat", "cli-signer")
	signer := signingID{"ABCDEF1234", "dev.quantumcat.mac"}
	if err := signer.check(pin); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := signer.remember(pin); err != nil {
			t.Fatal(err)
		}
	}
	reject := func(other signingID) {
		t.Helper()
		_, err := openAuthorizedApp(t.Context(), func(context.Context) (*Helper, error) {
			t.Fatal("launched an untrusted app")
			return nil, nil
		}, other, pin)
		if err == nil {
			t.Fatal("expected signer mismatch")
		}
	}
	reject(signingID{"AAAABBBB99", signer.bundle})
	reject(signingID{signer.team, "dev.quantumcat.other"})
	if err := os.Chmod(pin, 0666); err != nil {
		t.Fatal(err)
	}
	reject(signer)
	if err := os.Chmod(pin, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pin, nil, 0600); err != nil {
		t.Fatal(err)
	}
	reject(signer)
	if err := os.Remove(pin); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(pin+".missing", pin); err != nil {
		t.Fatal(err)
	}
	reject(signer)
}

func TestConcurrentFirstSigners(t *testing.T) {
	pin := filepath.Join(t.TempDir(), "cli-signer")
	signers := []signingID{{"ABCDEF1234", "dev.quantumcat.mac"}, {"AAAABBBB99", "dev.quantumcat.mac"}}
	results := make(chan error, len(signers))
	for _, signer := range signers {
		go func() { results <- signer.remember(pin) }()
	}
	first, second := <-results, <-results
	if (first == nil) == (second == nil) {
		t.Fatalf("expected exactly one initial signer, got %v, %v", first, second)
	}
}

func TestDiscoverAppDefault(t *testing.T) {
	bundle := filepath.Join(t.TempDir(), "QuantumCat.app")
	if ok, err := supportsDefault(t.Context(), bundle); ok || err != nil {
		t.Fatalf("absent app: %v, %v", ok, err)
	}
	dir := filepath.Join(bundle, "Contents")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		fields             string
		supported, invalid bool
	}{
		{"", false, false},
		{"<key>QCatCLIDefaultVersion</key><string>1</string>", true, false},
		{"<key>QCatCLIDefaultVersion</key><string>2</string>", false, true},
		{"<key>QCatCLIDefaultVersion</key><true/>", false, true},
	} {
		data := `<plist version="1.0"><dict>` + tc.fields + "</dict></plist>"
		if err := os.WriteFile(filepath.Join(dir, "Info.plist"), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if ok, err := supportsDefault(t.Context(), bundle); ok != tc.supported || (err != nil) != tc.invalid {
			t.Fatalf("fields %q: %v, %v", tc.fields, ok, err)
		}
	}
}

// Optionally exercise codesign against a real build without launching it.
func TestSignedAppRequirement(t *testing.T) {
	bundle := os.Getenv("QCAT_TEST_SIGNED_APP")
	if bundle == "" {
		t.Skip("set QCAT_TEST_SIGNED_APP to a signed QuantumCat.app")
	}
	s, err := appSigner(t.Context(), bundle)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := supportsDefault(t.Context(), bundle); err != nil || !ok {
		t.Fatalf("missing CLI preference support: %v", err)
	}
	if _, err := signedApp(t.Context(), bundle, s, true); err != nil {
		t.Fatal(err)
	}
	for _, other := range []signingID{{"0000000000", s.bundle}, {s.team, s.bundle + ".other"}} {
		if _, err := signedApp(t.Context(), bundle, other, false); err == nil {
			t.Fatal("codesign accepted a different team or bundle ID")
		}
	}
}

func TestLocateQuantumCat(t *testing.T) {
	old := signingID{"ABCDEF1234", "dev.quantumcat.mac"}
	beta := signingID{old.team, "dev.quantumcat.ios"}
	wrong := signingID{"9876543210", beta.bundle}
	const first = "QuantumCat.app"
	const second = "QuantumCat 2.app"
	for _, tc := range []struct {
		name      string
		installed map[string]signingID
		pin       signingID
		want      string
		fail      bool
	}{
		{"absent", nil, signingID{}, "", false},
		{"missing pin target", nil, beta, "", true},
		{"original only", map[string]signingID{first: old}, signingID{}, first, false},
		{"numbered only", map[string]signingID{second: beta}, beta, second, false},
		{"first beta install", map[string]signingID{second: beta}, signingID{}, second, false},
		{"renamed by update", map[string]signingID{first: beta}, beta, first, false},
		{"no implicit migration", map[string]signingID{first: old, second: beta}, old, first, false},
		{"explicit migration", map[string]signingID{first: old, second: beta}, beta, second, false},
		{"unknown signer", map[string]signingID{first: old, second: beta}, wrong, "", true},
		{"missing selected beta", map[string]signingID{first: old}, beta, "", true},
		{"duplicate matches", map[string]signingID{first: beta, second: beta}, beta, "", true},
		{"ambiguous first use", map[string]signingID{first: old, second: beta}, signingID{}, "", true},
		{"unrelated names", map[string]signingID{"QuantumCat Backup.app": beta, "QuantumCat 01.app": beta, "QuantumCat 2xapp": beta, "QuantumCat 22.app": beta}, beta, "QuantumCat 22.app", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name := range tc.installed {
				if err := os.Mkdir(filepath.Join(dir, name), 0700); err != nil {
					t.Fatal(err)
				}
			}
			got, err := locateApp(dir, tc.pin, func(path string) (signingID, error) { return tc.installed[filepath.Base(path)], nil })
			want := tc.want
			if want != "" {
				want = filepath.Join(dir, want)
			}
			if (err != nil) != tc.fail || got != want {
				t.Fatalf("got %q, %v; want %q, failure %t", got, err, want, tc.fail)
			}
		})
	}
}

func TestNumberedAppRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(dir, "QuantumCat 2.app")); err != nil {
		t.Fatal(err)
	}
	if _, err := locateApp(dir, signingID{}, nil); err == nil {
		t.Fatal("accepted symlink")
	}
}

func TestBadAppPin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cli-signer")
	for _, record := range []string{"", "ABCDEF1234\n", "ABCDEF1234\ncom.test", "ABCDEF1234\ncom.test\nextra\n", "ABCDEF1234\ncom.test or true\n", "invalid\ncom.test\n"} {
		if err := os.WriteFile(path, []byte(record), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readAppPin(path); err == nil {
			t.Fatalf("accepted invalid signer record %q", record)
		}
	}
}
