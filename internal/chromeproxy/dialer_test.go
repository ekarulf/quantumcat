package chromeproxy

import (
	"context"
	"errors"
	"syscall"
	"testing"
)

type testSocket struct {
	syscall.RawConn
	err error
}

func (s testSocket) Control(fn func(uintptr)) error {
	if s.err != nil {
		return s.err
	}
	fn(7)
	return nil
}

func TestBoundDialer(t *testing.T) {
	const handle uint64 = 0xfedcba9876543210
	var calls int
	var bindErr error
	bind := func(h uint64, fd uintptr) error {
		calls++
		if h != handle || fd != 7 {
			t.Fatal("wrong network handle or descriptor")
		}
		return bindErr
	}
	ctx := WithAndroidNetwork(t.Context(), handle)
	active, cancel := context.WithCancel(ctx)
	defer cancel()
	if boundDialer(t.Context(), bind) != nil || boundDialer(WithAndroidNetwork(ctx, 0), bind) != nil {
		t.Fatal("accepted unspecified network")
	}
	control := boundDialer(active, bind).ControlContext
	check := func(socket testSocket, want error, count int) {
		t.Helper()
		err := control(active, "tcp4", "192.0.2.1:443", socket)
		if !errors.Is(err, want) || calls != count {
			t.Fatalf("control returned %v after %d bind calls", err, calls)
		}
	}
	check(testSocket{}, nil, 1)
	bindErr = syscall.ENETUNREACH
	check(testSocket{}, bindErr, 2)
	check(testSocket{err: syscall.EBADF}, syscall.EBADF, 2)
	cancel()
	check(testSocket{}, context.Canceled, 2)
	if boundDialer(active, bind) != nil {
		t.Fatal("accepted retired session")
	}
}
