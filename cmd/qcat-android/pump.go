//go:build android || darwin || linux

package main

import (
	"context"
	"encoding/binary"
	"io"
	"os"
	"sync/atomic"
	"time"

	"github.com/ekarulf/quantumcat/internal/chromeproxy"
	"github.com/tailscale/wireguard-go/tun"
)

// Count only the VPN interface and initial TCP SYNs for its one listener.
// Do not keep packet buffers, endpoint addresses or connection identifiers.
type packetCounts struct {
	in, out, syn, oversize atomic.Int64
}

func (p *packetCounts) incoming(b []byte) {
	p.in.Add(1)
	if len(b) > chromeproxy.MTU {
		p.oversize.Add(1)
		return
	}
	if len(b) < 40 || b[0]>>4 != 4 || b[9] != 6 || binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
		return
	}
	off := int(b[0]&15) * 4
	if off >= 20 && len(b) >= off+20 && binary.BigEndian.Uint16(b[off+2:]) == chromeproxy.Port && b[off+13]&0x12 == 2 {
		p.syn.Add(1) // includes retransmissions
	}
}

// A healthy VPN finishes as soon as the last close packet is written. A
// blocked VPN must not prevent the next route from starting.
const drainLimit = 200 * time.Millisecond

// Android VpnService uses one raw IP datagram per nonblocking TUN read or
// write. Join both directions before releasing this generation's descriptor.
func pump(ctx context.Context, file *os.File, d tun.Device, counts *packetCounts) error {
	in, out := make(chan error, 1), make(chan error, 1)
	go func() { in <- fromSystem(file, d, counts) }()
	go func() { out <- toSystem(file, d, counts) }()
	var err error
	select {
	case err = <-in:
		in = nil
	case err = <-out:
		out = nil
	case <-ctx.Done():
		err = os.ErrClosed
	}
	// A canceled route can wake fromSystem first. In either case allow
	// toSystem to flush queued FINs and resets, including any in-flight write.
	if dev, ok := d.(interface{ BeginDrain() }); ok && out != nil && ctx.Err() != nil {
		dev.BeginDrain()
		select {
		case <-out:
			out = nil
		case <-time.After(drainLimit):
		}
	}
	file.Close()
	d.Close()
	if in != nil {
		<-in
	}
	if out != nil {
		<-out
	}
	return err
}

func fromSystem(file *os.File, d tun.Device, counts *packetCounts) error {
	buf := make([]byte, 65535)
	for {
		n, err := file.Read(buf)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.EOF
		}
		counts.incoming(buf[:n])
		if _, err = d.Write([][]byte{buf[:n]}, 0); err != nil {
			return err
		}
	}
}

func toSystem(file *os.File, d tun.Device, counts *packetCounts) error {
	buf := make([]byte, 65535+2*tun.ReadPacketSpacing)
	packets := make([]tun.ReadPacket, d.BatchSize())
	for {
		n, err := d.Read(buf, packets)
		if err != nil {
			return err
		}
		for _, pkt := range packets[:n] {
			written, err := file.Write(buf[pkt.Offset : pkt.Offset+pkt.Size])
			if err != nil {
				return err
			}
			if written != pkt.Size {
				return io.ErrShortWrite
			}
			counts.out.Add(1)
		}
	}
}

// The entry point is unused in Android shared libraries.
func main() {}
