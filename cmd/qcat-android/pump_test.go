//go:build android || darwin || linux

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/chromeproxy"
	"github.com/tailscale/wireguard-go/tun/netstack"
	"golang.org/x/sys/unix"
)

func TestPacketCounts(t *testing.T) {
	var counts packetCounts
	raw := make([]byte, 44)
	raw[0], raw[9], raw[37] = 0x46, 6, 2 // IPv4 with options, TCP SYN
	binary.BigEndian.PutUint16(raw[26:], chromeproxy.Port)
	for n := 0; n <= len(raw); n++ {
		counts.incoming(raw[:n])
	}
	raw[37] = 0x12 // SYN-ACK
	counts.incoming(raw)
	raw[37], raw[7] = 2, 1 // non-initial fragment
	counts.incoming(raw)
	raw[7], raw[27] = 0, 0 // another port
	counts.incoming(raw)
	counts.incoming(make([]byte, chromeproxy.MTU+1))
	if counts.in.Load() != 49 || counts.syn.Load() != 1 || counts.oversize.Load() != 1 {
		t.Fatal("counted a truncated packet, unexpected port, or fragment as a proxy SYN")
	}
}

// Two connected datagram descriptors model the packet boundaries and
// nonblocking I/O of an Android VPN without installing any system routes.
func packetPair(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_DGRAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, fd := range pair {
		// A macOS datagram socket's default receive queue fits only a
		// handful of TUN packets and may report ENOBUFS during a burst.
		if err := unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 256<<10); err != nil {
			unix.Close(pair[0])
			unix.Close(pair[1])
			t.Fatal(err)
		}
		if err := unix.SetNonblock(fd, true); err != nil {
			unix.Close(pair[0])
			unix.Close(pair[1])
			t.Fatal(err)
		}
	}
	a, b := os.NewFile(uintptr(pair[0]), "proxy"), os.NewFile(uintptr(pair[1]), "browser")
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

type echoPeer struct{}

func (echoPeer) DialTCPPort(ctx context.Context, port uint16) (net.Conn, error) {
	if port != chromeproxy.Port {
		return nil, errors.New("unexpected service")
	}
	c, echo := net.Pipe()
	go func() {
		defer echo.Close()
		io.Copy(echo, echo)
	}()
	return c, nil
}

func TestPump(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	proxy, system := packetPair(t)
	address := netip.MustParseAddr("192.0.2.2")
	front, err := chromeproxy.Open(address)
	if err != nil {
		t.Fatal(err)
	}
	remote, browser, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil, 1280)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 3)
	go func() { done <- front.Serve(ctx, func() []chromeproxy.Peer { return []chromeproxy.Peer{echoPeer{}} }) }()
	var packets packetCounts
	go func() { done <- pump(ctx, proxy, front.Device, &packets) }()
	go func() { done <- pump(ctx, system, remote, &packetCounts{}) }()
	conn, err := browser.DialContextTCPAddrPort(ctx, netip.AddrPortFrom(address, chromeproxy.Port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	// Vary the contents and cross many MTUs so a reused input buffer or
	// a lost packet offset corrupts the echoed stream.
	want := make([]byte, 71*1024+123)
	for i := range want {
		want[i] = byte(i ^ i>>8)
	}
	writer := make(chan error, 1)
	go func() { _, err := conn.Write(want); writer <- err }()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(conn, got); err != nil {
		select {
		case cause := <-done:
			t.Logf("worker exited: %v", cause)
		default:
		}
		t.Fatal(err)
	}
	if err := <-writer; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("packet corruption across buffer reuse")
	}
	if packets.syn.Load() < 1 || packets.in.Load() < 2 || packets.out.Load() < 2 || packets.oversize.Load() != 0 {
		t.Fatalf("bad counters in=%d out=%d syn=%d oversize=%d",
			packets.in.Load(), packets.out.Load(), packets.syn.Load(), packets.oversize.Load())
	}
	cancel()
	for range 3 {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("packet worker did not stop")
		}
	}
}

func TestPumpIdleShutdown(t *testing.T) {
	for _, mode := range []string{"cancel", "descriptor", "device"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			file, _ := packetPair(t)
			front, err := chromeproxy.Open(netip.MustParseAddr("192.0.2.2"))
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- pump(ctx, file, front.Device, &packetCounts{}) }()
			switch mode {
			case "cancel":
				cancel()
			case "descriptor":
				file.Close()
			case "device":
				front.Device.Close()
			}
			select {
			case err := <-done:
				if !errors.Is(err, os.ErrClosed) {
					t.Fatalf("unexpected shutdown error: %v", err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("idle read did not wake")
			}
		})
	}
}
