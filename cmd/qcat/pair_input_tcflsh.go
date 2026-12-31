//go:build aix || linux || solaris

package main

import "golang.org/x/sys/unix"

func flushPairInput(fd int) error {
	return unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH)
}
