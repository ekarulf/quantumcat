package chromeproxy

import (
	"context"
	"net"
	"syscall"
)

type androidNetworkKey struct{}

// WithAndroidNetwork pins direct TCP sockets to the Android Network selected
// for this VPN session. The platform separately binds DNS to that network.
func WithAndroidNetwork(ctx context.Context, handle uint64) context.Context {
	return context.WithValue(ctx, androidNetworkKey{}, handle)
}

func boundDialer(ctx context.Context, bind func(uint64, uintptr) error) *net.Dialer {
	handle, _ := ctx.Value(androidNetworkKey{}).(uint64)
	if handle == 0 || ctx.Err() != nil {
		return nil // NETWORK_UNSPECIFIED would clear an existing socket binding.
	}
	return &net.Dialer{ControlContext: func(ctx context.Context, _, _ string, socket syscall.RawConn) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		// Control runs after socket creation and before connect. Returning
		// either error prevents any attempt over the default network.
		var bindErr error
		if err := socket.Control(func(fd uintptr) { bindErr = bind(handle, fd) }); err != nil {
			return err
		}
		if bindErr != nil {
			return bindErr
		}
		return ctx.Err()
	}}
}
