package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"
	"slices"

	"go4.org/mem"
	"tailscale.com/derp"
	"tailscale.com/types/key"
)

// filterFrames wraps the original buffered client stream before derpserver.Accept.
// Return at most one frame per read. In particular, derpserver must authenticate
// the ClientInfo before a pipelined packet can reach the policy callback.
func filterFrames(r *bufio.Reader, allowed func(src, dst key.NodePublic, size int) bool) io.Reader {
	return &frameFilter{r: r, allowed: allowed}
}

type frameFilter struct {
	r        *bufio.Reader
	allowed  func(key.NodePublic, key.NodePublic, int) bool
	src      key.NodePublic
	started  bool
	mesh     bool // separate native mesh endpoint only
	watching bool

	header  [derp.FrameHeaderLen]byte
	frame   []byte // reusable storage for one length-checked frame
	pending []byte // unread portion of an accepted frame
	err     error  // a failed parse must never resume in the middle of a frame
}

// Discarded packets never enter derpserver's rate limiter. Disconnect an
// ordinary client that continuously sends to blocked destinations.
const maxConsecutiveDrops = 64

func (f *frameFilter) Read(p []byte) (int, error) {
	if len(p) == 0 || f.err != nil {
		return 0, f.err
	}
	for drops := 0; len(f.pending) == 0; drops++ {
		if drops == maxConsecutiveDrops {
			if !f.mesh || !f.watching {
				f.err = errors.New("too many consecutive denied DERP packets")
				return 0, f.err
			}
			// Independent registry refreshes can briefly disagree about a
			// server. Yield between batches without disconnecting every
			// other route sharing this authenticated watch.
			runtime.Gosched()
			drops = 0
		}
		f.pending, f.err = f.nextFrame()
		if f.err != nil {
			return 0, f.err
		}
	}
	n := copy(p, f.pending)
	f.pending = f.pending[n:]
	return n, nil
}

// nextFrame returns (nil, nil) only for a fully consumed, denied packet.
func (f *frameFilter) nextFrame() ([]byte, error) {
	if _, err := io.ReadFull(f.r, f.header[:]); err != nil {
		return nil, err
	}
	typ := derp.FrameType(f.header[0])
	size := binary.BigEndian.Uint32(f.header[1:])
	if !f.validFrame(typ, size) {
		return nil, fmt.Errorf("invalid DERP client frame type %d length %d", typ, size)
	}

	// Check the entire frame before forwarding any bytes or charging a packet.
	n := derp.FrameHeaderLen + int(size)
	f.frame = slices.Grow(f.frame[:0], n)[:n]
	copy(f.frame, f.header[:])
	body := f.frame[derp.FrameHeaderLen:]
	if _, err := io.ReadFull(f.r, body); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return nil, err
	}
	switch typ {
	case derp.FrameClientInfo:
		f.src = key.NodePublicFromRaw32(mem.B(body[:derp.KeyLen]))
		f.started = true
	case derp.FrameSendPacket:
		dst := key.NodePublicFromRaw32(mem.B(body[:derp.KeyLen]))
		if f.allowed == nil || !f.allowed(f.src, dst, len(body)-derp.KeyLen) {
			return nil, nil
		}
	case derp.FrameWatchConns:
		// One frame per read ensures derpserver checks the mesh key on
		// WatchConns before a subsequent ForwardPacket can be consumed.
		f.watching = true
	case derp.FrameForwardPacket:
		src := key.NodePublicFromRaw32(mem.B(body[:derp.KeyLen]))
		dst := key.NodePublicFromRaw32(mem.B(body[derp.KeyLen : 2*derp.KeyLen]))
		if f.allowed == nil || !f.allowed(src, dst, len(body)-2*derp.KeyLen) {
			return nil, nil
		}
	}
	return f.frame, nil
}

// Control frames are deliberately restricted on both endpoints. In
// particular a mesh peer cannot issue ClosePeer or a normal SendPacket.
func (f *frameFilter) validFrame(typ derp.FrameType, size uint32) bool {
	if !f.started {
		return typ == derp.FrameClientInfo && size >= derp.KeyLen+derp.NonceLen && size <= 256<<10
	}
	if f.mesh && !f.watching {
		return typ == derp.FrameWatchConns && size == 0
	}
	switch typ {
	case derp.FrameForwardPacket:
		return f.mesh && size >= 2*derp.KeyLen && size <= 2*derp.KeyLen+derp.MaxPacketSize
	case derp.FrameSendPacket:
		return !f.mesh && size >= derp.KeyLen && size <= derp.KeyLen+derp.MaxPacketSize
	case derp.FrameNotePreferred:
		return !f.mesh && size == 1
	case derp.FramePing:
		return size >= 8 && size <= 1000
	case derp.FramePong:
		return size == 8
	case derp.FrameKeepAlive:
		return size == 0
	}
	return false
}
