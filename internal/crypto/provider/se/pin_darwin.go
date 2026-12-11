package se

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"

	"github.com/ekarulf/quantumcat/internal/trust"
	"golang.org/x/sys/unix"
)

// pinHelper keeps the original installation usable after an upgrade removes
// it. Each call to open still starts a separate helper with its own key state.
func pinHelper() (open helperOpener, release func(), err error) {
	path, err := helperPath()
	if err != nil {
		return nil, nil, err
	}
	// helperPath returned a canonical path. Refuse substituted symlinks in
	// any component and avoid blocking on a substituted FIFO.
	file, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW_ANY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, nil, err
	}
	defer file.Close()
	installed, err := checkedHelperFile(file)
	if err != nil {
		return nil, nil, err
	}
	if err := checkPinnedPath(path, installed); err != nil {
		return nil, nil, err
	}

	// An fd survives unlink, but still sees in-place writes. Keep an fd to a
	// private copy made now, so every recovery uses the original contents.
	copyPath, cleanup, err := stageHelper(file)
	if err != nil {
		return nil, nil, err
	}
	defer cleanup()
	snapshot, err := os.Open(copyPath)
	if err != nil {
		return nil, nil, err
	}
	if after, err := file.Stat(); err != nil || !sameHelperVersion(installed, after) {
		snapshot.Close()
		return nil, nil, fmt.Errorf("Secure Enclave helper changed while pinning %s", path)
	}
	digest, err := helperDigest(snapshot)
	if err != nil {
		snapshot.Close()
		return nil, nil, err
	}

	installedVersion := func() os.FileInfo {
		if checkPinnedPath(path, installed) != nil {
			return nil
		}
		f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW_ANY|unix.O_NONBLOCK, 0)
		if err != nil {
			return nil
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !os.SameFile(installed, info) || installed.Size() != info.Size() {
			return nil
		}
		sum, err := helperDigest(f)
		if err != nil || sum != digest {
			return nil
		}
		return info
	}
	open = func(ctx context.Context) (*Helper, error) {
		// Wrappers and @loader_path libraries resolve resources relative to
		// the installed executable. Revalidate around launch before giving a
		// child the identity reference or asking it to generate a key.
		if before := installedVersion(); before != nil {
			h, err := start(exec.Command(path))
			if err == nil {
				// A shebang interpreter can open its script after Start returns.
				// Wait for a harmless protocol reply before the second check.
				_, err = h.call(ctx, 8, nil)
			}
			after := installedVersion()
			same := after != nil && sameHelperVersion(before, after)
			if err == nil && same {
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
		// Identity serializes launches and release, including cp's seek offset.
		stage, cleanup, err := stageHelper(snapshot)
		if err != nil {
			return nil, err
		}
		h, err := startWithCleanup(exec.Command(stage), cleanup)
		if err != nil {
			cleanup()
		}
		return h, err
	}
	return open, func() { snapshot.Close() }, nil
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

func stageHelper(file *os.File) (string, func(), error) {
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
	// CLONE_ACL is defined in Darwin's sys/clonefile.h.
	const cloneACL = 0x0004
	err = unix.Fclonefileat(int(file.Fd()), unix.AT_FDCWD, path, cloneACL)
	if errors.Is(err, unix.EXDEV) || errors.Is(err, unix.ENOTSUP) {
		err = copyHelperAcrossVolumes(file, path)
	}
	if err != nil {
		os.RemoveAll(dir)
		return "", nil, fmt.Errorf("stage pinned Secure Enclave helper: %w", err)
	}
	return path, func() { os.RemoveAll(dir) }, nil
}

func copyHelperAcrossVolumes(file *os.File, path string) error {
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	// macOS cp -p copies resource forks, ACLs, flags and extended attributes.
	// Ignore ambient COPYFILE_* settings which could disable that behavior.
	cp := exec.Command("/bin/cp", "-p", "/dev/fd/3", path)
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
