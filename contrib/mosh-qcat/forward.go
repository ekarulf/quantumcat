package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

// qcat binds the socket, including for port zero. Only accept a matching
// loopback listener before giving mosh-client the session key.
func forwardPort(r io.Reader, requested int) (string, error) {
	line, err := bufio.NewReader(r).ReadSlice('\n')
	if errors.Is(err, io.EOF) {
		return "", errors.New("qcat forward exited before reporting a listener, check that qcat supports --json and --exit-on-stdin-close")
	}
	if err != nil {
		return "", fmt.Errorf("reading qcat forward address: %w", err)
	}
	var reply struct {
		Network string
		Address netip.AddrPort
	}
	if err := json.Unmarshal(line, &reply); err != nil {
		return "", fmt.Errorf("invalid qcat forward response: %w", err)
	}
	addr := reply.Address
	if reply.Network != "udp" || addr.Addr() != netip.MustParseAddr("127.0.0.1") ||
		addr.Port() == 0 || (requested != 0 && int(addr.Port()) != requested) {
		return "", errors.New("unexpected qcat UDP listener")
	}
	return strconv.Itoa(int(addr.Port())), nil
}

func withForward(parent context.Context, qcat string, env, args []string, localPort int, client func(context.Context, string) error) error {
	ctx, stop := context.WithCancel(parent)
	defer stop()
	cmd := exec.CommandContext(ctx, qcat, args...)
	cmd.Env, cmd.Stderr = env, os.Stderr
	// Closing stdin requests a clean shutdown even on Windows. If the
	// wrapper dies, the OS closes its end of this pipe automatically.
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer stdin.Close()
	cmd.Cancel = stdin.Close
	cmd.WaitDelay = 3 * time.Second
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	timer := time.AfterFunc(time.Minute, stop)
	port, err := forwardPort(out, localPort)
	if !timer.Stop() {
		err = errors.New("timed out waiting for qcat forward to start")
	}
	if err != nil {
		stop()
		cmd.Wait()
		return err
	}

	// qcat down must also end the interactive client. Conversely, leaving
	// Mosh should stop only the forward this process created.
	done := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		stop()
		done <- err
	}()
	clientErr := client(ctx, port)
	if ctx.Err() != nil {
		return <-done
	}
	stop()
	<-done
	return clientErr
}

func runClient(ctx context.Context, executable, port, key string) error {
	cmd := exec.CommandContext(ctx, executable, "127.0.0.1", port)
	cmd.Env = moshEnvironment(os.Environ(), key)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	// Let mosh-client restore the terminal. Windows does not support SIGTERM.
	if runtime.GOOS != "windows" {
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	}
	cmd.WaitDelay = 3 * time.Second
	return cmd.Run()
}
