//go:build android && cgo

package chromeproxy

/*
#cgo LDFLAGS: -landroid
#include <android/multinetwork.h>
*/
import "C"

import (
	"context"
	"errors"
	"net"
)

func directDialer(ctx context.Context) *net.Dialer {
	return boundDialer(ctx, func(handle uint64, fd uintptr) error {
		if C.android_setsocknetwork(C.net_handle_t(handle), C.int(fd)) != 0 {
			return errors.New("Android socket network unavailable")
		}
		return nil
	})
}
