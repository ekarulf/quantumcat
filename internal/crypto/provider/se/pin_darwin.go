package se

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/ekarulf/quantumcat/internal/trust"
	"golang.org/x/sys/unix"
)

// An identity retains the installed helper's location and, when readable,
// its startup image. Workers can then recover without an installed copy.
type pinnedHelper struct {
	path      string
	installed os.FileInfo
	image     *os.File
	digest    [sha256.Size]byte
	launched  bool // The installed helper has passed the OS execution checks.
}

func pinHelper() (helperOpener, func(), error) {
	path, err := helperPath()
	if err != nil {
		return nil, nil, err
	}
	installed, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	p := &pinnedHelper{path: path, installed: installed}
	if err := checkPinnedPath(path, installed); err != nil {
		return nil, nil, err
	}

	file, err := openHelperFile(path)
	if errors.Is(err, os.ErrPermission) {
		// Execute-only native helpers can run in place, but cannot be copied.
		return p.open, func() {}, nil
	}
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	info, err := checkedHelperFile(file)
	if err != nil {
		return nil, nil, err
	}
	if !sameHelperVersion(installed, info) {
		return nil, nil, fmt.Errorf("Secure Enclave helper changed while opening %s", path)
	}

	// An fd survives unlink, but still sees in-place writes. Pin a private
	// copy once, then unlink it and keep only its read-only descriptor.
	copyPath, cleanup, err := stageHelper(file)
	if err != nil {
		return nil, nil, err
	}
	p.image, err = os.Open(copyPath)
	err = errors.Join(err, cleanup())
	if err != nil {
		if p.image != nil {
			p.image.Close()
		}
		return nil, nil, err
	}
	if after, err := file.Stat(); err != nil || !sameHelperVersion(installed, after) {
		p.image.Close()
		return nil, nil, fmt.Errorf("Secure Enclave helper changed while pinning %s", path)
	}
	p.digest, err = helperDigest(p.image)
	if err != nil {
		p.image.Close()
		return nil, nil, err
	}
	return p.open, func() { p.image.Close() }, nil
}

// The canonical path from helperPath must not acquire symlinks. O_NONBLOCK
// prevents a substituted FIFO from blocking the open before validation.
func openHelperFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW_ANY|unix.O_NONBLOCK, 0)
}

func (p *pinnedHelper) installedVersion() os.FileInfo {
	if err := checkPinnedPath(p.path, p.installed); err != nil {
		return nil
	}
	if p.image == nil {
		info, err := os.Lstat(p.path)
		if err == nil && sameHelperVersion(p.installed, info) {
			return info
		}
		return nil
	}
	f, err := openHelperFile(p.path)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !os.SameFile(p.installed, info) || p.installed.Size() != info.Size() {
		return nil
	}
	sum, err := helperDigest(f)
	if err != nil || sum != p.digest {
		return nil
	}
	return info
}

func (p *pinnedHelper) open(ctx context.Context) (*Helper, error) {
	// Wrappers and @loader_path libraries resolve resources relative to the
	// installed executable. Revalidate around launch before sharing identity
	// data or generating keys in the child.
	if before := p.installedVersion(); before != nil {
		h, err := start(exec.Command(p.path))
		if err == nil {
			// A shebang interpreter can open its script after Start returns.
			// Wait for a harmless protocol reply before the second check.
			_, err = h.call(ctx, 8, nil)
		}
		after := p.installedVersion()
		same := after != nil && sameHelperVersion(before, after)
		if err == nil && same {
			p.launched = true
			return h, nil
		}
		if h != nil {
			h.Close()
		}
		if same {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p.image == nil {
		return nil, fmt.Errorf("execute-only Secure Enclave helper changed or is unavailable at %s; restart qcat with the intended installation", p.path)
	}
	// The private copy has session-owned permissions. Only reuse it after
	// an actual verified launch at the original location, where the OS
	// applies the installation's execution policy, including its ACL.
	if !p.launched {
		return nil, fmt.Errorf("Secure Enclave helper changed before its first verified launch at %s", p.path)
	}
	// Identity serializes launches and release, including cp's seek offset.
	stage, cleanup, err := stageHelper(p.image)
	if err != nil {
		return nil, err
	}
	h, err := startWithCleanup(exec.Command(stage), func() {
		if err := cleanup(); err != nil {
			log.Printf("qcat: remove staged Secure Enclave helper: %v", err)
		}
	})
	if err != nil {
		err = errors.Join(err, cleanup())
	}
	return h, err
}

func helperDigest(f *os.File) ([sha256.Size]byte, error) {
	h := sha256.New()
	_, err := io.Copy(h, f)
	var sum [sha256.Size]byte
	h.Sum(sum[:0])
	return sum, err
}

func sameHelperVersion(before, after os.FileInfo) bool {
	return os.SameFile(before, after) && before.Size() == after.Size() &&
		before.ModTime().Equal(after.ModTime()) &&
		before.Sys().(*syscall.Stat_t).Ctimespec == after.Sys().(*syscall.Stat_t).Ctimespec
}

func checkPinnedPath(path string, pinned os.FileInfo) error {
	resolved, err := trustedHelper(path, qcatExecutable, os.Geteuid() != 0)
	if err != nil {
		return err
	}
	current, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if resolved != path || !os.SameFile(pinned, current) {
		return fmt.Errorf("Secure Enclave helper changed at %s", path)
	}
	return nil
}

func checkedHelperFile(f *os.File) (os.FileInfo, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 || info.Mode().Perm()&0022 != 0 {
		return nil, fmt.Errorf("%s: expected a trusted executable regular file", f.Name())
	}
	if err := trust.Owner(info); err != nil {
		return nil, fmt.Errorf("%s: %w", f.Name(), err)
	}
	return info, nil
}

func stageHelper(file *os.File) (string, func() error, error) {
	// Darwin cannot exec /dev/fd/N. Use the system's sticky temporary
	// directory rather than a caller-provided TMPDIR, including when root.
	tmp, err := resolveHelperLinks("/private/tmp", "", false)
	if err != nil {
		return "", nil, fmt.Errorf("untrusted temporary directory: %w", err)
	}
	dir, err := os.MkdirTemp(tmp, "qcat-helper-")
	if err != nil {
		return "", nil, err
	}
	path := filepath.Join(dir, "qcat-se")
	cleanup := func() error { return os.RemoveAll(dir) }
	if err := copyHelper(file, path); err != nil {
		return "", nil, errors.Join(fmt.Errorf("stage pinned Secure Enclave helper: %w", err), cleanup())
	}
	return path, cleanup, nil
}

func copyHelper(file *os.File, path string) error {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	// macOS cp copies data and extended attributes by default. The private
	// file must not inherit installation ACLs or flags that prohibit deletion.
	// Ignore ambient COPYFILE_* settings that would drop extended attributes.
	cp := exec.Command("/bin/cp", "/dev/fd/3", path)
	cp.Env = []string{"LC_ALL=C"}
	cp.ExtraFiles = []*os.File{file}
	if output, err := cp.CombinedOutput(); err != nil {
		return fmt.Errorf("cp: %w: %s", err, output)
	}
	// /dev/fd/3 reports the descriptor's read-only mode to cp. Restore
	// execution for the owner, without importing set-ID bits.
	if err := os.Chmod(path, 0700); err != nil {
		return err
	}
	// cp can synthesize a new quarantine record, losing the original
	// provenance. Preserve the source record when one exists.
	const quarantine = "com.apple.quarantine"
	n, err := unix.Fgetxattr(int(file.Fd()), quarantine, nil)
	if errors.Is(err, unix.ENOATTR) || errors.Is(err, unix.ENOTSUP) {
		return nil
	}
	if err != nil {
		return err
	}
	value := make([]byte, n)
	n, err = unix.Fgetxattr(int(file.Fd()), quarantine, value)
	if err != nil {
		return err
	}
	return unix.Setxattr(path, quarantine, value[:n], 0)
}
