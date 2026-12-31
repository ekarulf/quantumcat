//go:build !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !solaris && !windows

package main

import "errors"

func flushPairInput(fd int) error {
	return errors.ErrUnsupported
}
