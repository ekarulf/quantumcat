package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ekarulf/quantumcat/internal/trust"
	"golang.org/x/sys/windows"
)

// Keep full access for the test user, then add a specific grant for Everyone.
func grantEveryone(t *testing.T, path, flags, rights string) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;" + user.User.Sid.String() + ")(A;" + flags + ";" + rights + ";;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestPrivateIdentityIgnoresInheritedReaders(t *testing.T) {
	parent := t.TempDir()
	grantEveryone(t, parent, "OICI", "GR")
	s := Store{Dir: filepath.Join(parent, "nested", "qcat")}
	if err := s.Init(t.Context(), "test", "software"); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Dir, "identity.json")
	for _, path := range []string{s.Dir, path} {
		sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			t.Fatal(err)
		}
		control, _, err := sd.Control()
		if err != nil || control&windows.SE_DACL_PROTECTED == 0 || strings.Contains(sd.String(), ";;;WD)") {
			t.Fatalf("%s: expected a protected private DACL, got %s (%v)", path, sd, err)
		}
	}
	_, _, _, close, err := s.Identity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	close()
	grantEveryone(t, path, "", "GR")
	if _, _, _, _, err := s.Identity(t.Context()); err == nil || !strings.Contains(err.Error(), "unsafe access") {
		t.Fatalf("readable identity accepted or wrong error: %v", err)
	}
}

func TestPeerAndAncestorACLs(t *testing.T) {
	parent := t.TempDir()
	s := Store{Dir: filepath.Join(parent, "qcat")}
	path := filepath.Join(s.Dir, "peers", "remote.qpeer")
	if err := WriteNew(path, struct{}{}); err != nil {
		t.Fatal(err)
	}
	grantEveryone(t, path, "", "GR")
	if err := trust.Path(path, false); err != nil {
		t.Fatalf("public descriptor with read-only access: %v", err)
	}
	grantEveryone(t, path, "", "GW")
	if _, err := s.Peers(); err == nil || !strings.Contains(err.Error(), "unsafe access") {
		t.Fatalf("writable descriptor accepted or wrong error: %v", err)
	}
	grantEveryone(t, parent, "", "0x40") // FILE_DELETE_CHILD
	if err := s.checkStore(); err == nil || !strings.Contains(err.Error(), "unsafe access") {
		t.Fatalf("replaceable directory accepted or wrong error: %v", err)
	}
}

func TestRejectReparseAncestor(t *testing.T) {
	parent := t.TempDir()
	target := filepath.Join(parent, "actual")
	if err := trust.MkdirPrivate(target); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(parent, "link")
	if err := os.Symlink(target, link); err != nil {
		if errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
			t.Skip("Windows account lacks symlink creation privilege")
		}
		t.Fatal(err)
	}
	s := Store{Dir: filepath.Join(link, "qcat")}
	if err := s.Init(t.Context(), "test", "software"); err == nil {
		t.Fatal("accepted a reparse point in the config path")
	}
	if _, err := os.Stat(filepath.Join(target, "qcat")); !os.IsNotExist(err) {
		t.Fatalf("wrote through the reparse point: %v", err)
	}
}
