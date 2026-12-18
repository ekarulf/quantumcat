//go:build !windows

package transport

import "syscall"

const relayConnRefused = syscall.ECONNREFUSED
