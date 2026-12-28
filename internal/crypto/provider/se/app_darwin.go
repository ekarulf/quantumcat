//go:build darwin && !ios

package se

import (
	"context"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"

	"github.com/ekarulf/quantumcat/internal/trust"
)

const applicationsDir = "/Applications"

// TestFlight appends a number if the original name is occupied. Only
// consider the standard name or its numbered siblings in /Applications.
var numberedApp = regexp.MustCompile(`^QuantumCat ([2-9]|[1-9][0-9]+)\.app$`)

// AppDefault reads only the preference. Status and down must work even
// after the grant is revoked, without loading a signing key.
func AppDefault(ctx context.Context) (bool, error) {
	app, err := findApp(ctx, applicationsDir, true)
	if app == nil {
		return false, err
	}
	app.first.Close()
	return true, nil
}

// In automatic mode nil, nil means the app was not selected. Once selected,
// failure to open the app identity must never switch to a different key.
func OpenAppIdentity(ctx context.Context, automatic bool) (*AppIdentity, error) {
	app, err := findApp(ctx, applicationsDir, automatic)
	if app == nil {
		return nil, err
	}
	return app.identity(ctx)
}

type appSource struct {
	signer signingID
	pin    string
	open   helperOpener
	first  *Helper
}

func findApp(ctx context.Context, dir string, automatic bool) (*appSource, error) {
	ordinary, err := helperProcessPolicy(os.Getuid(), os.Geteuid(), os.Getgid(), os.Getegid())
	if err != nil || !ordinary {
		if automatic {
			return nil, nil
		}
		return nil, errors.New("--app requires a regular user session without sudo or set-ID")
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	pin := filepath.Join(base, "QuantumCat", "cli-signer")
	pinned, err := readAppPin(pin)
	if err != nil {
		return nil, err
	}
	bundle, err := locateApp(dir, pinned, func(path string) (signingID, error) { return appSigner(ctx, path) })
	if err != nil {
		return nil, err
	}
	if bundle == "" {
		if automatic {
			return nil, nil
		}
		return nil, errors.New("install QuantumCat in /Applications to use --app")
	}
	if automatic {
		ok, err := supportsDefault(ctx, bundle)
		if err != nil {
			return nil, err
		}
		if !ok {
			if pinned != (signingID{}) {
				return nil, errors.New("trusted QuantumCat app lacks CLI preference support")
			}
			return nil, nil
		}
	}
	signer := pinned
	if signer == (signingID{}) {
		signer, err = appSigner(ctx, bundle)
		if err != nil {
			return nil, err
		}
	}
	open, err := signedApp(ctx, bundle, signer, automatic)
	if err != nil {
		return nil, err
	}
	app := &appSource{signer: signer, pin: pin, open: open}
	if automatic {
		selected, err := app.preferred(ctx)
		if err != nil || !selected {
			return nil, err
		}
	}
	return app, nil
}

// Displayed identities only narrow the search. signedApp verifies the
// selected bundle against the signer before any preference or key access.
// Never choose by directory order or silently switch a pinned identity.
func locateApp(dir string, pinned signingID, inspect func(string) (signingID, error)) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var selected string
	for _, entry := range entries {
		if entry.Name() != "QuantumCat.app" && !numberedApp.MatchString(entry.Name()) {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		if err := trust.Path(path, true); err != nil {
			return "", err
		}
		if pinned != (signingID{}) {
			signer, err := inspect(path)
			if err != nil {
				return "", err
			}
			if signer != pinned {
				continue
			}
		}
		if selected != "" {
			return "", errors.New("multiple matching QuantumCat apps in /Applications; keep one trusted copy")
		}
		selected = path
	}
	if selected == "" && pinned != (signingID{}) {
		return "", errors.New("trusted QuantumCat team and bundle not found in /Applications; verify the installation or use --app=false for standalone")
	}
	return selected, nil
}

// Older builds never offered a default. Do not launch them or open a GUI.
// The plist only gates discovery. codesign independently checks the marker.
func supportsDefault(ctx context.Context, bundle string) (bool, error) {
	if _, err := os.Lstat(bundle); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	path := filepath.Join(bundle, "Contents", "Info.plist")
	if err := trust.Path(path, false); err != nil {
		return false, err
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/plutil", "-convert", "json", "-o", "-", path)
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	data, err := cmd.Output()
	if err != nil {
		return false, fmt.Errorf("read QuantumCat app capabilities: %w", err)
	}
	var info struct{ QCatCLIDefaultVersion string }
	if err := json.Unmarshal(data, &info); err != nil {
		return false, err
	}
	switch info.QCatCLIDefaultVersion {
	case "":
		return false, nil
	case "1":
		return true, nil
	default:
		return false, errors.New("unsupported QuantumCat CLI preference version")
	}
}

func (app *appSource) preferred(ctx context.Context) (bool, error) {
	if err := app.signer.check(app.pin); err != nil {
		return false, err
	}
	h, err := app.open(ctx)
	if err != nil {
		return false, err
	}
	data, err := h.callLimited(ctx, 12, nil, 1024)
	if err == nil && len(data) == 1 && data[0] == 1 {
		app.first = h
		return true, nil
	}
	h.Close()
	if err != nil {
		return false, fmt.Errorf("read QuantumCat CLI preference: %w", err)
	}
	if len(data) != 1 || data[0] != 0 {
		return false, errors.New("invalid QuantumCat CLI preference")
	}
	return false, nil
}

func (app *appSource) identity(ctx context.Context) (*AppIdentity, error) {
	// Reuse the preference reader for the initial authorization. Subsequent
	// recovery and KEM workers always get fresh instances of the same binary.
	defer func() {
		if app.first != nil {
			app.first.Close()
		}
	}()
	return openAuthorizedApp(ctx, func(ctx context.Context) (*Helper, error) {
		if app.first != nil {
			h := app.first
			app.first = nil
			return h, nil
		}
		return app.open(ctx)
	}, app.signer, app.pin)
}

func openAuthorizedApp(ctx context.Context, open helperOpener, signer signingID, pin string) (*AppIdentity, error) {
	if err := signer.check(pin); err != nil {
		return nil, err
	}
	i, err := openIdentity(ctx, nil, open)
	if err != nil {
		return nil, err
	}
	if len(i.public) != mldsa.MLDSA87PublicKeySize {
		i.Close()
		return nil, errors.New("invalid Mac app public key")
	}
	// A denied or incomplete first run must not choose the trusted signer.
	if err := signer.remember(pin); err != nil {
		i.Close()
		return nil, err
	}
	return &AppIdentity{i}, nil
}

// The app must run in place with its signed entitlements. Unlike qcat-se,
// it can't be staged or selected via a helper override. Check the signed
// protocol version before launch so older apps never open a window.
func signedApp(ctx context.Context, bundle string, signer signingID, automatic bool) (helperOpener, error) {
	contents := filepath.Join(bundle, "Contents")
	bin := filepath.Join(contents, "MacOS")
	path := filepath.Join(bin, "QuantumCat")
	for _, dir := range []string{bundle, contents, bin} {
		if err := trust.Path(dir, true); err != nil {
			return nil, fmt.Errorf("check the QuantumCat app installation: %w", err)
		}
	}
	if err := trust.Path(path, false); err != nil {
		return nil, err
	}
	initial, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	requirement := signer.requirement(numberedApp.MatchString(filepath.Base(bundle)))
	if automatic {
		requirement += " and info[QCatCLIDefaultVersion] = \"1\""
	}
	verify := codesign(ctx, "--verify", "--strict", requirement, bundle)
	if err := verify.Run(); err != nil {
		return nil, fmt.Errorf("install a signed QuantumCat app with qcat CLI access support: %w", err)
	}
	unchanged := func() error {
		current, err := os.Lstat(path)
		if err != nil || !sameHelperVersion(initial, current) {
			return errors.New("QuantumCat app changed while running; restart the CLI command")
		}
		return nil
	}
	return func(ctx context.Context) (*Helper, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := unchanged(); err != nil {
			return nil, err
		}
		cmd := exec.Command(path, "--qcat-cli-helper-v1")
		cmd.Env = []string{"PATH=/usr/bin:/bin"}
		cmd.Dir = "/"
		h, err := start(cmd)
		if err != nil {
			return nil, err
		}
		if err := unchanged(); err != nil {
			h.Close()
			return nil, err
		}
		return h, nil
	}, nil
}
