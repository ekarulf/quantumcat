package trust

import (
	"errors"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The protected DACL is in place at creation, before any key bytes can be
// written. Directory ACEs also protect newly created children.
func privateAttributes(directory bool) (*windows.SecurityAttributes, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := user.User.Sid.String()
	flags := ""
	if directory {
		flags = "OICI"
	}
	ace := "(A;" + flags + ";FA;;;"
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P" + ace + sid + ")" + ace + "SY)" + ace + "BA)")
	if err != nil {
		return nil, err
	}
	return &windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}, nil
}

// MkdirPrivate creates missing directories with a protected DACL, or
// validates the existing directory. Every ancestor must protect its entries.
func MkdirPrivate(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	var missing []string
	parent := abs
	for {
		_, err := os.Lstat(parent)
		if err == nil {
			break
		}
		if !os.IsNotExist(err) || filepath.Dir(parent) == parent {
			return err
		}
		missing = append(missing, parent)
		parent = filepath.Dir(parent)
	}
	if len(missing) == 0 {
		if err := checkPath(abs, true, private); err != nil {
			return err
		}
		return Ancestors(abs)
	}
	if err := checkParents(parent); err != nil {
		return err
	}
	sa, err := privateAttributes(true)
	if err != nil {
		return err
	}
	for i := len(missing) - 1; i >= 0; i-- {
		name, err := windows.UTF16PtrFromString(missing[i])
		if err != nil {
			return err
		}
		err = windows.CreateDirectory(name, sa)
		if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return &os.PathError{Op: "mkdir", Path: missing[i], Err: err}
		}
		if err := checkPath(missing[i], true, private); err != nil {
			return err
		}
	}
	return nil
}

// CreatePrivateFile creates a new file exclusively and validates the resulting
// permissions before admitting any data, including on filesystems without ACLs.
func CreatePrivateFile(path string) (*os.File, error) {
	sa, err := privateAttributes(false)
	if err != nil {
		return nil, err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		0, sa, windows.CREATE_NEW, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, &os.PathError{Op: "create", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(h), path)
	if err := File(f, true); err != nil {
		f.Close()
		os.Remove(path)
		return nil, err
	}
	return f, nil
}
