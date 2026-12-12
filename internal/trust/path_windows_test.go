package trust

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestWindowsModifyMask(t *testing.T) {
	const m = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_WRITE | windows.FILE_GENERIC_EXECUTE | windows.DELETE
	if m != ntfsModify|synchronize || synchronize != windows.SYNCHRONIZE {
		t.Fatalf("Windows Modify is %#x, expected %#x", m, ntfsModify|synchronize)
	}
}

// Open the same kind of read-only handle as the ancestor walk. All ACLs
// below are synthetic. No drive or profile permissions are changed.
func directoryHandle(t *testing.T, path string) windows.Handle {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(h) })
	return h
}

func TestWindowsRootACL(t *testing.T) {
	root := filepath.VolumeName(os.Getenv("SystemRoot")) + `\`
	if len(root) != 3 {
		t.Skip("no local system drive")
	}
	h := directoryHandle(t, root)
	dir := t.TempDir()
	child := directoryHandle(t, dir)
	if !fixedNTFSRoot(h) || fixedNTFSRoot(child) || fixedNTFSRoot(windows.InvalidHandle) {
		t.Fatal("failed to distinguish the local system volume root from a child or invalid handle")
	}
	const modify = "(A;;0x1301bf;;;AU)"
	const inheritedOnly = "(A;OICIIO;0x1301bf;;;AU)"
	const sandbox = "(A;OICI;0x1301bf;;;S-1-5-21-1-2-3-1002)(A;OICIID;0x1200a9;;;S-1-5-21-1-2-3-1002)"
	for _, tc := range []struct {
		name   string
		handle windows.Handle
		path   string
		policy accessPolicy
		aces   string
		allow  bool
	}{
		{"reported drive", h, root, ancestor, modify + inheritedOnly, true},
		{"inherit only on nested folder", child, dir, ancestor, inheritedOnly, true},
		{"sandbox group on Local", child, dir, ancestor, sandbox, false},
		{"writable ancestor", child, dir, ancestor, modify, false},
		{"substituted folder", child, root, ancestor, modify, false},
		{"unknown volume", windows.InvalidHandle, root, ancestor, modify, false},
		{"configuration folder", h, root, integrity, modify, false},
		{"private store", h, root, private, modify, false},
		{"other group", h, root, ancestor, "(A;;0x1301bf;;;WD)", false},
		{"delete child", h, root, ancestor, "(A;;0x1301ff;;;AU)", false},
		{"additional delete child", h, root, ancestor, modify + "(A;;0x40;;;AU)", false},
		{"additional change ACL", h, root, ancestor, modify + "(A;;WD;;;AU)", false},
		{"additional change owner", h, root, ancestor, modify + "(A;;WO;;;AU)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sd, err := windows.SecurityDescriptorFromString("D:P" + tc.aces)
			if err != nil {
				t.Fatal(err)
			}
			acl, _, err := sd.DACL()
			if err != nil || acl == nil {
				t.Fatalf("DACL: %v", err)
			}
			err = checkACL(tc.handle, tc.path, tc.policy, acl, func(*windows.SID) bool { return false })
			if tc.allow && err != nil {
				t.Fatal(err)
			}
			if !tc.allow && (err == nil || !strings.Contains(err.Error(), "unsafe access")) {
				t.Fatalf("expected unsafe access, got %v", err)
			}
		})
	}
}
