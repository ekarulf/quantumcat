// Package control provides same-user local session status and shutdown.
package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type endpoint struct {
	name, address string
}

// Directory scopes CLI sessions to the selected identity store. The two
// directories are siblings to preserve the available Unix socket path length.
type Directory struct {
	path string
	app  bool
}

func ForStore(dir string, app bool) Directory {
	if app {
		return Directory{path: filepath.Join(dir, "app"), app: true}
	}
	return Directory{path: filepath.Join(dir, "run")}
}

func Start(ctx context.Context, dir, name string, status func() any, stop func()) (func(), error) {
	return StartPeer(ctx, dir, name, "", status, stop)
}

func StartPeer(ctx context.Context, dir, name, peer string, status func() any, stop func()) (func(), error) {
	return ForStore(dir, false).StartPeer(ctx, name, peer, status, stop)
}

// StartPeer records peer identity explicitly, independent of runtime names.
func (d Directory) StartPeer(ctx context.Context, name, peer string, status func() any, stop func()) (func(), error) {
	ln, err := listenRuntime(d.path, name)
	if err != nil {
		return nil, err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.SetDeadline(time.Now().Add(time.Second))
			var req struct{ Command string }
			d := json.NewDecoder(io.LimitReader(c, 128))
			err = d.Decode(&req)
			if err == nil {
				switch req.Command {
				case "info":
					json.NewEncoder(c).Encode(struct{ Peer string }{peer})
				case "status":
					json.NewEncoder(c).Encode(status())
				case "stop":
					json.NewEncoder(c).Encode(map[string]string{"stopping": name})
					stop()
				default:
					json.NewEncoder(c).Encode(map[string]string{"error": "unknown command"})
				}
			}
			c.Close()
		}
	}()
	unhook := context.AfterFunc(ctx, func() { ln.Close() })
	return func() { unhook(); ln.Close(); <-done }, nil
}

func Query(dir, name, command string) (map[string]json.RawMessage, error) {
	return ForStore(dir, false).Query(name, command)
}

func (d Directory) Query(name, command string) (map[string]json.RawMessage, error) {
	if name != "" && (strings.ContainsAny(name, "/\\") || name == "." || name == "..") {
		return nil, errors.New("invalid runtime name")
	}
	entries, err := listRuntimes(d.path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]json.RawMessage{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := map[string]json.RawMessage{}
	// An exact runtime name takes precedence over any peer with the same name.
	runtimeTarget := false
	for _, e := range entries {
		if name != "" && e.name == name {
			runtimeTarget = true
		}
	}
	for _, e := range entries {
		n, path := e.name, e.address
		if name != "" && n != name {
			if runtimeTarget {
				continue
			}
			b, err := request(path, "info")
			var info struct{ Peer string }
			if err != nil || json.Unmarshal(b, &info) != nil {
				continue
			}
			// App aliases are case-insensitive, unlike standalone peer files.
			if info.Peer != name && !(d.app && strings.EqualFold(info.Peer, name)) {
				continue
			}
		}
		b, err := request(path, command)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED) {
				continue
			}
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if !json.Valid(b) {
			return nil, fmt.Errorf("%s: invalid runtime response", n)
		}
		out[n] = json.RawMessage(b)
	}
	return out, nil
}

func request(path, command string) ([]byte, error) {
	c, err := dialRuntime(path)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if err := json.NewEncoder(c).Encode(map[string]string{"Command": command}); err != nil {
		return nil, err
	}
	limit := int64(1 << 20)
	if command == "status" {
		// Raw engine status includes up to 4,096 peers. The CLI reduces
		// the response to the displayed fields only after receiving it.
		limit = 8 << 20
	}
	return readResponse(c, limit)
}

func readResponse(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("runtime response exceeds %d bytes", limit)
	}
	return b, err
}
