// Package trust validates local filesystem objects used as trust inputs.
package trust

import (
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

type accessPolicy int

const (
	integrity accessPolicy = iota
	private
	ancestor
)

// TrustedInstaller owns some Windows system directories, including volume
// roots. It is a trusted principal while traversing ancestors.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

// Path rejects reparse points and objects that other users can modify.
func Path(path string, directory bool) error {
	return checkPath(path, directory, integrity)
}

// Ancestors walks the original spelling of the path, so a junction in the
// middle cannot disappear through prior symlink resolution.
func Ancestors(path string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	return checkParents(filepath.Dir(abs))
}

func checkParents(parent string) error {
	for {
		if err := checkPath(parent, true, ancestor); err != nil {
			return err
		}
		next := filepath.Dir(parent)
		if next == parent {
			return nil
		}
		parent = next
	}
}

func checkPath(path string, directory bool, policy accessPolicy) error {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer windows.CloseHandle(h)
	return checkHandle(h, path, directory, policy)
}

// File validates the exact handle from which the caller will read or write.
func File(f *os.File, secret bool) error {
	policy := integrity
	if secret {
		policy = private
	}
	return checkHandle(windows.Handle(f.Fd()), f.Name(), false, policy)
}

func checkHandle(h windows.Handle, path string, directory bool, policy accessPolicy) error {
	kind, err := windows.GetFileType(h)
	if err != nil {
		return err
	}
	if kind != windows.FILE_TYPE_DISK {
		return fmt.Errorf("%s: expected an on-disk object", path)
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		return fmt.Errorf("%s: unexpected file type or reparse point", path)
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return &os.PathError{Op: "read permissions", Path: path, Err: err}
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	trusted := func(sid *windows.SID) bool {
		return sid != nil && (sid.Equals(user.User.Sid) || sid.IsWellKnown(windows.WinLocalSystemSid) ||
			sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || (policy == ancestor && sid.String() == trustedInstaller))
	}
	owner, _, err := sd.Owner()
	if err != nil || !trusted(owner) {
		return fmt.Errorf("%s: untrusted owner", path)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return fmt.Errorf("%s: missing access control list", path)
	}
	return checkACL(h, path, policy, acl, trusted)
}

func checkACL(h windows.Handle, path string, policy accessPolicy, acl *windows.ACL, trusted func(*windows.SID) bool) error {
	// An ancestor such as C:\ can grant users permission to create new
	// children. Replacing an existing, protected child requires DELETE on
	// that child or FILE_DELETE_CHILD on its parent. Check both.
	const deleteChild = 0x40
	var forbidden windows.ACCESS_MASK = windows.GENERIC_ALL | windows.GENERIC_WRITE | windows.DELETE |
		windows.WRITE_DAC | windows.WRITE_OWNER | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES | deleteChild
	if policy != ancestor {
		forbidden |= windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA
	}
	if policy == private {
		forbidden |= windows.GENERIC_READ | windows.FILE_READ_DATA | windows.FILE_READ_EA
	}
	for i := uint16(0); i < acl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, uint32(i), &ace); err != nil {
			return err
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("%s: unsupported access control entry type %d", path, ace.Header.AceType)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ace.Mask&forbidden != 0 && !trusted(sid) && !sid.IsWellKnown(windows.WinCreatorOwnerRightsSid) {
			// A physical NTFS root has no parent entry to rename or
			// delete. Its Modify grant cannot replace a protected child.
			// Check each ACE independently, including later, broader grants.
			if policy == ancestor && rootModifyCandidate(path, sid.String(), uint32(ace.Mask)) && fixedNTFSRoot(h) {
				continue
			}
			return fmt.Errorf("%s: unsafe access granted to %s (blocked mask %#x)", path, sid, ace.Mask&forbidden)
		}
	}
	return nil
}

// Verify the directory handle we checked, not a new lookup of the drive
// letter. Unknown filesystems, failed queries and truncated names fail closed.
func fixedNTFSRoot(h windows.Handle) bool {
	const volumeNameGUID = 1
	var name [64]uint16
	n, err := windows.GetFinalPathNameByHandle(h, &name[0], uint32(len(name)), volumeNameGUID)
	if err != nil || n == 0 || n >= uint32(len(name)) ||
		!volumeRootName.MatchString(windows.UTF16ToString(name[:n])) ||
		windows.GetDriveType(&name[0]) != windows.DRIVE_FIXED {
		return false
	}
	var fs [32]uint16
	var flags uint32
	err = windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, &flags, &fs[0], uint32(len(fs)))
	return err == nil && flags&windows.FILE_PERSISTENT_ACLS != 0 && windows.UTF16ToString(fs[:]) == "NTFS"
}
