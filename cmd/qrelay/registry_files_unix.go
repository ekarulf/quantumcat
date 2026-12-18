//go:build !windows

package main

import (
	"errors"
	"os"
	"syscall"
)

func checkPrivate(_ *os.File, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || (info.Mode() != 0600 && info.Mode() != 0400) {
		return errors.New("expected a file owned by the service user with mode 0600 or 0400")
	}
	return nil
}
