//go:build !windows

package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ekarulf/quantumcat/internal/trust"
)

func platformDefaultDir() (string, error) {
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" {
		return filepath.Join(dir, "qcat"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", nil
	}
	return filepath.Join(home, ".config", "qcat"), nil
}

func openConfigFile(path string, _ bool) (*os.File, error) {
	return os.Open(path)
}

func validateOpenFile(f *os.File, st os.FileInfo, secret bool) error {
	if secret && st.Mode().Perm()&0077 != 0 {
		return errors.New("identity file must have mode 0600")
	}
	if err := trust.Owner(st); err != nil {
		return err
	}
	if st.Mode().Perm()&0022 != 0 {
		return fmt.Errorf("%s: authorization file is group/other writable", f.Name())
	}
	return trust.Path(f.Name(), false)
}

func mkdirPrivate(path string) error {
	return os.MkdirAll(path, 0700)
}

func createPrivateFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
}
