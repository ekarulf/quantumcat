package chromeproxy

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"sync"

	"github.com/tailscale/wireguard-go/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// MTU is the largest IP packet accepted by the Android proxy interface.
const MTU = 1280

// Read directly from a bounded link queue. A blocked Android writer must
// never stall a TCP worker or race an unbuffered packet send against Close
// when the network changes. The queue discards excess packets like a NIC.
type device struct {
	link     *channel.Endpoint
	stack    *stack.Stack
	events   chan tun.Event
	readCtx  context.Context
	endRead  context.CancelFunc
	mu       sync.RWMutex
	draining bool
	closed   bool
}

// Open binds a userspace TCP listener. It never listens on the LAN.
// The Android VPN interface address must differ from the proxy address.
func Open(address netip.Addr) (*Frontend, error) {
	if !address.Is4() || !address.IsGlobalUnicast() {
		return nil, errors.New("expected a unicast IPv4 address")
	}
	d := &device{
		link: channel.New(256, MTU, ""),
		stack: stack.New(stack.Options{
			NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
			TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol},
		}),
		events: make(chan tun.Event, 1),
	}
	d.readCtx, d.endRead = context.WithCancel(context.Background())
	const nic = 1
	addr := tcpip.AddrFrom4(address.As4())
	proto := tcpip.ProtocolAddress{Protocol: header.IPv4ProtocolNumber, AddressWithPrefix: addr.WithPrefix()}
	if err := d.stack.CreateNIC(nic, d.link); err != nil {
		d.Close()
		return nil, errors.New(err.String())
	}
	if err := d.stack.AddProtocolAddress(nic, proto, stack.AddressProperties{}); err != nil {
		d.Close()
		return nil, errors.New(err.String())
	}
	d.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: nic}})
	listener, err := gonet.ListenTCP(d.stack, tcpip.FullAddress{NIC: nic, Addr: addr, Port: Port}, header.IPv4ProtocolNumber)
	if err != nil {
		d.Close()
		return nil, err
	}
	d.events <- tun.EventUp
	return &Frontend{Device: d, listener: listener}, nil
}

func (d *device) Name() (string, error)    { return "qcat", nil }
func (d *device) File() *os.File           { return nil }
func (d *device) MTU() (int, error)        { return MTU, nil }
func (d *device) BatchSize() int           { return 1 }
func (d *device) Events() <-chan tun.Event { return d.events }

func (d *device) Read(slab []byte, packets []tun.ReadPacket) (int, error) {
	packet := d.link.ReadContext(d.readCtx)
	if packet == nil {
		// Cancellation may win the select even with packets in the queue.
		// Drain in order, including the final TCP resets, without blocking.
		packet = d.link.Read()
	}
	if packet == nil {
		return 0, os.ErrClosed
	}
	defer packet.DecRef()
	const offset = tun.ReadPacketSpacing
	if len(packets) == 0 || len(slab) < packet.Size()+2*offset {
		return 0, tun.ErrTooManySegments
	}
	n := 0
	for _, part := range packet.AsSlices() {
		n += copy(slab[offset+n:], part)
	}
	packets[0] = tun.ReadPacket{Offset: offset, Size: n}
	return 1, nil
}

func (d *device) Write(bufs [][]byte, offset int) (int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	if d.draining || d.closed {
		return 0, os.ErrClosed
	}
	for i, data := range bufs {
		if offset < 0 || offset > len(data) {
			return i, os.ErrInvalid
		}
		b := data[offset:]
		if len(b) < header.IPv4MinimumSize || len(b) > MTU || b[0]>>4 != 4 || header.IPv4(b).TransportProtocol() != header.TCPProtocolNumber {
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(b)})
		d.link.InjectInbound(header.IPv4ProtocolNumber, pkt)
		pkt.DecRef()
	}
	return len(bufs), nil
}

// BeginDrain rejects new traffic and aborts the old TCP endpoints while the
// outbound link is still attached. Closing the link first discards its queue
// and leaves idle browser sockets waiting for a close they will never receive.
func (d *device) BeginDrain() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.draining {
		return
	}
	d.draining = true
	d.stack.Close()
	d.endRead()
}

func (d *device) Close() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed {
		d.closed = true
		if !d.draining {
			d.stack.Close()
			d.endRead()
		}
		d.link.Close()
		d.stack.Wait()
		close(d.events)
	}
	return nil
}
