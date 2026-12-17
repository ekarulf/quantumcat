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
