//go:build darwin && !ios

package se

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/ekarulf/quantumcat/internal/trust"
)

// Developers sign their own builds. Bind future launches to the team and
// bundle ID, allowing upgrades and certificate renewal by the same team.
type signingID struct {
	team, bundle string
}

func codesign(ctx context.Context, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/usr/bin/codesign", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LC_ALL=C"}
	return cmd
}

func appSigner(ctx context.Context, bundle string) (signingID, error) {
	out, err := codesign(ctx, "-dv", bundle).CombinedOutput()
	if err != nil {
		return signingID{}, fmt.Errorf("install a signed QuantumCat app with qcat CLI access support: %w", err)
	}
	return parseSigner(string(out))
}

var (
	validTeam   = regexp.MustCompile("^[A-Z0-9]{10}$")
	validBundle = regexp.MustCompile("^[A-Za-z0-9-]+([.][A-Za-z0-9-]+)*$")
)

// Treat the display output as untrusted until codesign verifies both fields
// against the signed bundle. Never interpolate arbitrary requirement text.
func parseSigner(display string) (signingID, error) {
	var s signingID
	for line := range strings.SplitSeq(display, "\n") {
		if team, ok := strings.CutPrefix(line, "TeamIdentifier="); ok {
			if s.team != "" || !validTeam.MatchString(team) {
				return signingID{}, errors.New("invalid QuantumCat signing team")
			}
			s.team = team
		}
		if bundle, ok := strings.CutPrefix(line, "Identifier="); ok {
			if s.bundle != "" || !validBundle.MatchString(bundle) {
				return signingID{}, errors.New("invalid QuantumCat bundle identifier")
			}
			s.bundle = bundle
		}
	}
	if s.team == "" || s.bundle == "" {
		return signingID{}, errors.New("missing QuantumCat signing team or bundle identifier")
	}
	return s, nil
}

// TestFlight uses an Apple leaf, so its subject OU is not the developer
// team. Require Apple's TestFlight signing OID and both signed entitlements.
// Keep all bundle and helper checks outside the choice of certificate.
// https://developer.apple.com/documentation/devicemanagement/allowing-and-denying-apps-and-binaries
func (s signingID) requirement(testFlightOnly bool) string {
	cert := fmt.Sprintf(`certificate leaf[field.1.2.840.113635.100.6.1.25.1] exists and entitlement["com.apple.developer.team-identifier"] = %q and entitlement["com.apple.application-identifier"] = %q`, s.team, s.team+"."+s.bundle)
	if !testFlightOnly {
		cert = fmt.Sprintf(`certificate leaf[subject.OU] = %q or (%s)`, s.team, cert)
	}
	return fmt.Sprintf(`-R=anchor apple generic and identifier %q and (%s) and info[CFBundleIdentifier] = %q and info[QCatCLIHelperVersion] = "1" and info[CFBundleExecutable] = "QuantumCat"`, s.bundle, cert, s.bundle)
}

func (s signingID) record() string { return s.team + "\n" + s.bundle + "\n" }

// An absent record is distinct from an empty or damaged record. Discovery
// is read-only, even when the user has never installed the app.
func readAppPin(path string) (signingID, error) {
	var zero signingID
	if err := trust.Path(path, false); errors.Is(err, os.ErrNotExist) {
		return zero, nil
	} else if err != nil {
		return zero, err
	}
	dir := filepath.Dir(path)
	if err := trust.Path(dir, true); err != nil {
		return zero, err
	}
	if err := trust.Ancestors(dir); err != nil {
		return zero, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return zero, err
	}
	fields := strings.Split(string(data), "\n")
	if len(fields) != 3 || fields[2] != "" || !validTeam.MatchString(fields[0]) || !validBundle.MatchString(fields[1]) {
		return zero, fmt.Errorf("invalid QuantumCat signer record at %s", path)
	}
	return signingID{fields[0], fields[1]}, nil
}

func (s signingID) check(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := trust.Path(dir, true); err != nil {
		return err
	}
	if err := trust.Ancestors(dir); err != nil {
		return err
	}
	pinned, err := readAppPin(path)
	if err != nil {
		return err
	}
	if pinned != (signingID{}) && pinned != s {
		return fmt.Errorf("QuantumCat signing team or bundle identifier does not match %s; verify the app before resetting trust", path)
	}
	return nil
}

// Link a complete record without ever replacing another client's first pin.
func (s signingID) remember(path string) error {
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return s.check(path)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".cli-signer-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(s.record())
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Link(f.Name(), path); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return s.check(path)
}
