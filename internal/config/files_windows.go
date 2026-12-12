package config

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/ekarulf/quantumcat/internal/trust"
	"golang.org/x/sys/windows"
)

func profileFolder(env string, id *windows.KNOWNFOLDERID) (string, error) {
	if dir := os.Getenv(env); filepath.IsAbs(dir) {
		return dir, nil
	}
	dir, err := windows.KnownFolderPath(id, windows.KF_FLAG_DEFAULT)
	if err != nil || !filepath.IsAbs(dir) {
		return "", fmt.Errorf("cannot resolve %s; specify --config DIR or QCAT_CONFIG_DIR", env)
	}
	return dir, nil
}

func platformDefaultDir() (string, error) {
	profile, err := profileFolder("USERPROFILE", windows.FOLDERID_Profile)
	if err != nil {
		return "", err
	}
	local, err := profileFolder("LOCALAPPDATA", windows.FOLDERID_LocalAppData)
	if err != nil {
		return "", err
	}
	return selectStore(filepath.Join(profile, ".config", "qcat"), filepath.Join(local, "qcat"))
}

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
	// Existing directories may grant read access, e.g. when exporting a
	// public descriptor. Files always receive their own private DACL.
	if err := trust.Path(path, true); err == nil {
		return trust.Ancestors(path)
	} else if !os.IsNotExist(err) {
		return err
	}
	return trust.MkdirPrivate(path)
}

func createPrivateFile(path string) (*os.File, error) {
	return trust.CreatePrivateFile(path)
}
