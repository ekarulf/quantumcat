package control

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ekarulf/quantumcat/internal/trust"
	"golang.org/x/sys/windows"
	"tailscale.com/safesocket"
)

// A private directory advertises session names. Its markers hold no address:
// clients derive the pipe name themselves and verify its owner and ACL.
func pipeScope(dir string) (string, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	canonical, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String() + "\x00" + canonical + "\x00", nil
}

func pipeAddress(scope, name string) string {
	return fmt.Sprintf(`\\.\pipe\qcat-%x`, sha256.Sum256([]byte(scope+name)))
}

type registeredPipe struct {
	net.Listener
	marker *os.File
}

func (p *registeredPipe) Close() error {
	// Remove the marker before releasing the pipe name for the next process.
	p.marker.Close()
	return p.Listener.Close()
}

func listenRuntime(dir, name string) (net.Listener, error) {
	if err := trust.MkdirPrivate(dir); err != nil {
		return nil, err
	}
	scope, err := pipeScope(dir)
	if err != nil {
		return nil, err
	}
	// ListenCurrentUser atomically claims the first instance and grants only
	// the current user permission to connect or serve another instance.
	ln, err := safesocket.ListenCurrentUser(pipeAddress(scope, name))
	if err != nil {
		return nil, err
	}
	// Hex preserves case-sensitive runtime names on case-insensitive volumes.
	path := filepath.Join(dir, hex.EncodeToString([]byte(name))+".pipe")
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		ln.Close()
		return nil, err
	}
	// A process exit closes both kernel handles even after a crash. OPEN_ALWAYS
	// also reclaims a regular marker left behind by an interrupted filesystem.
	h, err := windows.CreateFile(p, windows.DELETE, 0, nil, windows.OPEN_ALWAYS,
		windows.FILE_FLAG_DELETE_ON_CLOSE|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		ln.Close()
		return nil, &os.PathError{Op: "register runtime", Path: path, Err: err}
	}
	return &registeredPipe{Listener: ln, marker: os.NewFile(uintptr(h), path)}, nil
}

func listRuntimes(dir string) ([]endpoint, error) {
	if err := trust.Path(dir, true); err != nil {
		return nil, err
	}
	if err := trust.Ancestors(dir); err != nil {
		return nil, err
	}
	scope, err := pipeScope(dir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []endpoint
	for _, e := range entries {
		base, ok := strings.CutSuffix(e.Name(), ".pipe")
		if !ok || !e.Type().IsRegular() || base == "" {
			continue
		}
		name, err := hex.DecodeString(base)
		if err != nil {
			continue
		}
		out = append(out, endpoint{string(name), pipeAddress(scope, string(name))})
	}
	return out, nil
}

func dialRuntime(address string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return safesocket.ConnectCurrentUserContext(ctx, address)
}
