package config

import (
	"os"

	"github.com/ekarulf/quantumcat/internal/trust"
	"golang.org/x/sys/windows"
)

func openConfigFile(path string, trusted bool) (*os.File, error) {
	if !trusted {
		return os.Open(path)
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(h), path), nil
}

func validateOpenFile(f *os.File, _ os.FileInfo, secret bool) error {
	if err := trust.Ancestors(f.Name()); err != nil {
		return err
	}
	return trust.File(f, secret)
}

func mkdirPrivate(path string) error {
	return trust.MkdirPrivate(path)
}

func createPrivateFile(path string) (*os.File, error) {
	return trust.CreatePrivateFile(path)
}
