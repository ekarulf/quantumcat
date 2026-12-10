//go:build !windows

package control

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func listenRuntime(dir, name string) (net.Listener, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 {
		return nil, errors.New("runtime directory must have mode 0700")
	}
	path := filepath.Join(dir, name+".sock")
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("runtime path is not a socket")
		}
		c, err := net.DialTimeout("unix", path, 200*time.Millisecond)
		if err == nil {
			c.Close()
			return nil, errors.New("this Quantumcat command is already running")
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func listRuntimes(dir string) ([]endpoint, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []endpoint
	for _, e := range entries {
		if name, ok := strings.CutSuffix(e.Name(), ".sock"); ok && e.Type()&os.ModeSocket != 0 {
			out = append(out, endpoint{name, filepath.Join(dir, e.Name())})
		}
	}
	return out, nil
}

func dialRuntime(path string) (net.Conn, error) {
	return net.DialTimeout("unix", path, time.Second)
}
