package se

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/ekarulf/quantumcat/internal/trust"
	"golang.org/x/sys/unix"
)

// pinHelper keeps the original installation usable after an upgrade removes
// it. Each call to open still starts a separate helper with its own key state.
func pinHelper() (open func() (*Helper, error), release func(), err error) {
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
	pinned, err := checkedHelperFile(file)
	if err == nil {
		err = checkPinnedPath(path, pinned)
	}
	if err != nil {
		file.Close()
		return nil, nil, err
	}

	// Identity serializes launches and release, including cp's shared seek offset.
	open = func() (*Helper, error) {
		if _, err := checkedHelperFile(file); err != nil {
			return nil, err
		}
		return startStagedHelper(file)
	}
	return open, func() { file.Close() }, nil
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
	if resolved != path || !os.SameFile(current, pinned) {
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

func startStagedHelper(file *os.File) (*Helper, error) {
	// Darwin cannot exec /dev/fd/N. Use the system's sticky temporary
	// directory rather than a caller-provided TMPDIR, including when root.
	tmp, err := resolveHelperLinks("/private/tmp", "", false)
	if err != nil {
		return nil, fmt.Errorf("untrusted temporary directory: %w", err)
	}
	dir, err := os.MkdirTemp(tmp, "qcat-helper-")
	if err != nil {
		return nil, err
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
		return nil, fmt.Errorf("stage pinned Secure Enclave helper: %w", err)
	}
	// A script's interpreter opens its argument after exec returns. Keep the
	// snapshot until Wait completes, including when a reusable worker dies.
	cleanup := func() { os.RemoveAll(dir) }
	h, err := startWithCleanup(exec.Command(path), cleanup)
	if err != nil {
		cleanup()
		return nil, err
	}
	return h, nil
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
