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
		return signingID{}, fmt.Errorf("install a signed QuantumCat app with Command-Line Access support: %w", err)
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

func (s signingID) requirement() string {
	return fmt.Sprintf("-R=anchor apple generic and identifier %q and certificate leaf[subject.OU] = %q and info[CFBundleIdentifier] = %q and info[QCatCLIHelperVersion] = \"1\" and info[CFBundleExecutable] = \"QuantumCat\"", s.bundle, s.team, s.bundle)
}

func (s signingID) record() string { return s.team + "\n" + s.bundle + "\n" }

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
	if err := trust.Path(path, false); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if string(data) != s.record() {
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
