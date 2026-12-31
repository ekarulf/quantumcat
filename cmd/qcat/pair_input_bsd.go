//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package main

import "golang.org/x/sys/unix"

func flushPairInput(fd int) error {
	// BSD TIOCFLUSH takes a pointer to a mask. TCIFLUSH equals FREAD
	// on these targets and leaves pending terminal output intact.
	return unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, unix.TCIFLUSH)
}
