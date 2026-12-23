//go:build !android || !cgo

package chromeproxy

import (
	"context"
	"net"
	"runtime"
)

func directDialer(context.Context) *net.Dialer {
	if runtime.GOOS == "android" {
		return nil // Without the NDK there is no safe per-socket binding.
	}
	return new(net.Dialer)
}
