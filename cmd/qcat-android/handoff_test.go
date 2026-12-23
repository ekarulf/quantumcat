//go:build android || darwin || linux

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/chromeproxy"
	"github.com/tailscale/wireguard-go/tun"
	"github.com/tailscale/wireguard-go/tun/netstack"
	"golang.org/x/sys/unix"
)

// Keep the browser stack and the Android end of the VPN alive across two
// sessions. A successful new connection alone does not prove the old socket
// got its FIN or RST.
func TestHandoffClosesIdleStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	proxy, system := packetPair(t)
	address := netip.MustParseAddr("192.0.2.2")
	remote, browser, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil, chromeproxy.MTU)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		pump(ctx, system, remote, &packetCounts{})
	}()
	defer func() { cancel(); <-done }()

	start := func() (net.Conn, func()) {
		t.Helper()
		dup, err := unix.FcntlInt(proxy.Fd(), unix.F_DUPFD_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		if err := unix.SetNonblock(dup, true); err != nil {
			unix.Close(dup)
			t.Fatal(err)
		}
		file := os.NewFile(uintptr(dup), "vpn")
		front, err := chromeproxy.Open(address)
		if err != nil {
			file.Close()
			t.Fatal(err)
		}
		route, stop := context.WithCancel(ctx)
		var workers sync.WaitGroup
		workers.Go(func() { pump(route, file, front.Device, &packetCounts{}) })
		workers.Go(func() {
			front.Serve(route, func() []chromeproxy.Peer { return []chromeproxy.Peer{echoPeer{}} })
		})
		shutdown := func() { stop(); workers.Wait() }
		t.Cleanup(shutdown)
		c, err := browser.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(address, chromeproxy.Port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(c, "ready"); err != nil {
			t.Fatal(err)
		}
		var b [5]byte
		if _, err := io.ReadFull(c, b[:]); err != nil || string(b[:]) != "ready" {
			t.Fatalf("proxy exchange: %q, %v", b, err)
		}
		return c, shutdown
	}
	old, stop := start()
	stop()
	_, stopNext := start()
	defer stopNext()
	if _, err := old.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatalf("previous browser connection never received a close: %v", err)
	}
}

// Block a single outbound packet behind a full socket buffer. Draining
// must expire even if the host never reads the queued traffic.
type blockedOutput struct {
	tun.Device
	sent chan struct{}
}

func (d *blockedOutput) BeginDrain()    {}
func (d *blockedOutput) Close() error   { return nil }
func (d *blockedOutput) BatchSize() int { return 1 }
func (d *blockedOutput) Read(_ []byte, packets []tun.ReadPacket) (int, error) {
	select {
	case <-d.sent:
		return 0, os.ErrClosed
	default:
		close(d.sent)
		packets[0] = tun.ReadPacket{Size: 1}
		return 1, nil
	}
}

func TestPumpBlockedDrain(t *testing.T) {
	fds, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fds[1])
	if err := unix.SetNonblock(fds[0], true); err != nil {
		unix.Close(fds[0])
		t.Fatal(err)
	}
	file := os.NewFile(uintptr(fds[0]), "blocked")
	defer file.Close()
	buf := make([]byte, 4096)
	for {
		if _, err := unix.Write(fds[0], buf); errors.Is(err, unix.EAGAIN) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	d := &blockedOutput{sent: make(chan struct{})}
	done := make(chan error, 1)
	go func() { done <- pump(ctx, file, d, &packetCounts{}) }()
	<-d.sent
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a blocked write prevented VPN shutdown")
	}
}
