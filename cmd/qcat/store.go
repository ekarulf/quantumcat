package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/control"
	"github.com/ekarulf/quantumcat/internal/crypto/provider"
	"github.com/ekarulf/quantumcat/internal/macapp"
)

// Only the client reads app state. Server authorizations and writes always
// require the standalone store.
type clientStore interface {
	Peer(string) (config.Peer, error)
	Peers() ([]config.Peer, error)
	Identity(context.Context) (provider.Identity, provider.NewKEM, config.IdentityFile, func(), error)
}

type storeOptions struct {
	dir string
	app *bool // nil when --app was omitted
}

type storeMode uint8

const (
	standaloneMode storeMode = iota
	appMode
	automaticMode
)

// Resolve after parsing each command's flags so help doesn't require an app
// installation or a working configuration. An explicit directory always
// selects the standalone store, even in a shell that defaults to the app.
func (o storeOptions) mode() (storeMode, error) {
	var app bool
	if o.app != nil {
		app = *o.app
	} else if o.dir != "" {
		return standaloneMode, nil
	} else if value, ok := os.LookupEnv("QCAT_USE_APP"); ok {
		if value != "0" && value != "1" {
			return standaloneMode, errors.New("QCAT_USE_APP must be 0 or 1")
		}
		app = value == "1"
	} else if runtime.GOOS == "darwin" && os.Getenv("QCAT_CONFIG_DIR") == "" && os.Getenv("XDG_CONFIG_HOME") == "" {
		return automaticMode, nil
	}
	if !app {
		return standaloneMode, nil
	}
	if runtime.GOOS != "darwin" {
		return standaloneMode, errors.New("--app requires macOS")
	}
	return appMode, nil
}

// Resolve the store and its CLI runtime without opening the app.
func (o storeOptions) resolve() (dir string, mode storeMode, err error) {
	mode, err = o.mode()
	if err != nil {
		return "", standaloneMode, err
	}
	dir = o.dir
	if dir == "" {
		dir, err = config.DefaultDir()
		if err != nil {
			return "", standaloneMode, err
		}
		if dir == "" {
			return "", standaloneMode, errors.New("configuration directory unavailable; specify --config DIR")
		}
	}
	return dir, mode, nil
}

// For status, down and edits only the preference is needed. Never request
// a key for these commands. A standalone server ignores the client default.
func (o storeOptions) selection(ctx context.Context, server bool) (string, bool, error) {
	dir, mode, err := o.resolve()
	if err != nil {
		return "", false, err
	}
	if mode == automaticMode && !server {
		app, err := macapp.Default(ctx)
		if err != nil {
			return "", false, fmt.Errorf("read Mac app default (use --app=false for standalone): %w", err)
		}
		return dir, app, nil
	}
	return dir, mode == appMode, nil
}

func (o storeOptions) standalone(ctx context.Context, server bool) (config.Store, error) {
	dir, app, err := o.selection(ctx, server)
	if err != nil {
		return config.Store{}, err
	}
	if app {
		return config.Store{}, errors.New("the Mac app identity is client-only. Manage identity and pairings in QuantumCat or use --app=false for standalone commands")
	}
	return config.Store{Dir: dir}, nil
}

type clientSource struct {
	clientStore
	sessions control.Directory
	close    func()
}

func (o storeOptions) open(ctx context.Context) (clientSource, error) {
	dir, mode, err := o.resolve()
	if err != nil {
		return clientSource{}, err
	}
	if mode != standaloneMode {
		c, err := macapp.Open(ctx, mode == automaticMode)
		if err != nil {
			if mode == automaticMode {
				return clientSource{}, fmt.Errorf("Mac app access failed (use --app=false for standalone): %w", err)
			}
			return clientSource{}, err
		}
		if c != nil {
			return clientSource{c, control.ForStore(dir, true), c.Close}, nil
		}
	}
	return clientSource{config.Store{Dir: dir}, control.ForStore(dir, false), func() {}}, nil
}
