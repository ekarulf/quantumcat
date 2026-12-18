package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"
	"testing/iotest"
	"time"

	"tailscale.com/derp"
	"tailscale.com/types/key"
)

func filterTestFrame(typ derp.FrameType, body []byte) []byte {
	header := binary.BigEndian.AppendUint32([]byte{byte(typ)}, uint32(len(body)))
	return append(header, body...)
}

func filterTestLogin(src key.NodePublic) []byte {
	return filterTestFrame(derp.FrameClientInfo, append(src.AppendTo(nil), make([]byte, derp.NonceLen)...))
}

func TestFilterFrames(t *testing.T) {
	src, blocked, dst := key.NewNode().Public(), key.NewNode().Public(), key.NewNode().Public()
	login := filterTestLogin(src)
	send := filterTestFrame(derp.FrameSendPacket, append(dst.AppendTo(nil), "ok"...))
	// The denied payload itself looks like a complete permitted frame.
	deny := filterTestFrame(derp.FrameSendPacket, append(blocked.AppendTo(nil), send...))
	controls := bytes.Join([][]byte{
		filterTestFrame(derp.FramePing, make([]byte, 8)),
		filterTestFrame(derp.FramePong, make([]byte, 8)),
		filterTestFrame(derp.FrameNotePreferred, []byte{1}),
		filterTestFrame(derp.FrameKeepAlive, nil),
	}, nil)
	stream := bytes.Join([][]byte{login, deny, controls, send, deny, send}, nil)
	want := bytes.Join([][]byte{controls, send, send}, nil)
	for _, fragmented := range []bool{false, true} {
		var input io.Reader = bytes.NewReader(stream)
		if fragmented {
			input = iotest.OneByteReader(input)
		}
		br := bufio.NewReader(input)
		if _, err := br.Peek(1); err != nil { // bytes buffered by the HTTP upgrade
			t.Fatal(err)
		}
		var calls int
		r := filterFrames(br, func(from, to key.NodePublic, size int) bool {
			calls++
			if from != src || (calls%2 == 0 && (to != dst || size != 2)) ||
				(calls%2 == 1 && (to != blocked || size != len(send))) {
				t.Fatalf("wrong endpoint or size on callback %d", calls)
			}
			return to == dst
		})
		buf := make([]byte, len(stream))
		if n, err := r.Read(buf); err != nil || !bytes.Equal(buf[:n], login) || calls != 0 {
			t.Fatalf("login read returned %d bytes, %v and %d policy calls", n, err, calls)
		}
		got, err := io.ReadAll(iotest.OneByteReader(r))
		if err != nil || calls != 4 || !bytes.Equal(got, want) {
			t.Fatalf("fragmented=%v: got %d bytes, %v and %d calls", fragmented, len(got), err, calls)
		}
	}
}

func TestFilterRejectsInvalidFrames(t *testing.T) {
	login := filterTestLogin(key.NewNode().Public())
	for _, tc := range []struct {
		typ  derp.FrameType
		size uint32
	}{
		{derp.FrameClientInfo, derp.KeyLen + derp.NonceLen},
		{derp.FrameForwardPacket, 2 * derp.KeyLen},
		{derp.FrameWatchConns, 0},
		{derp.FrameClosePeer, derp.KeyLen},
		{derp.FrameRecvPacket, derp.KeyLen},
		{0xff, 0},
		{derp.FrameSendPacket, derp.KeyLen - 1},
		{derp.FrameSendPacket, derp.KeyLen + derp.MaxPacketSize + 1},
		{derp.FrameSendPacket, ^uint32(0)},
		{derp.FramePing, 7},
		{derp.FramePing, 1001},
		{derp.FramePong, 9},
		{derp.FrameNotePreferred, 2},
		{derp.FrameKeepAlive, 1},
	} {
		header := binary.BigEndian.AppendUint32([]byte{byte(tc.typ)}, tc.size)
		input := bytes.Join([][]byte{login, header, login}, nil)
		r := filterFrames(bufio.NewReader(bytes.NewReader(input)), nil)
		got, err := io.ReadAll(r)
		if err == nil || errors.Is(err, io.ErrUnexpectedEOF) || !bytes.Equal(got, login) {
			t.Fatalf("frame %+v: got %d bytes and %v", tc, len(got), err)
		}
		if n, err := r.Read(make([]byte, 1)); n != 0 || err == nil {
			t.Fatal("resumed parsing after invalid frame")
		}
	}
}

func TestFilterRequiresInitialClientInfo(t *testing.T) {
	for _, input := range [][]byte{
		filterTestFrame(derp.FrameSendPacket, make([]byte, derp.KeyLen)),
		filterTestFrame(derp.FramePing, make([]byte, 8)),
		filterTestFrame(derp.FrameClientInfo, make([]byte, derp.KeyLen+derp.NonceLen-1)),
		binary.BigEndian.AppendUint32([]byte{byte(derp.FrameClientInfo)}, (256<<10)+1),
	} {
		r := filterFrames(bufio.NewReader(bytes.NewReader(input)), nil)
		if got, err := io.ReadAll(r); err == nil || errors.Is(err, io.ErrUnexpectedEOF) || len(got) != 0 {
			t.Fatalf("invalid login: got %d bytes and %v", len(got), err)
		}
	}
}

func TestFilterBoundsAndTruncation(t *testing.T) {
	login := filterTestFrame(derp.FrameClientInfo, make([]byte, 256<<10))
	send := filterTestFrame(derp.FrameSendPacket, make([]byte, derp.KeyLen+derp.MaxPacketSize))
	for _, n := range []int{1, derp.FrameHeaderLen, len(send) - 1, len(send)} {
		input := bytes.Join([][]byte{login, send[:n]}, nil)
		calls := 0
		r := filterFrames(bufio.NewReaderSize(bytes.NewReader(input), 16), func(_, _ key.NodePublic, size int) bool {
			calls++
			return size == derp.MaxPacketSize
		})
		got, err := io.ReadAll(r)
		if n == len(send) {
			if err != nil || calls != 1 || !bytes.Equal(input, got) {
				t.Fatalf("max frame: got %d bytes, %v and %d calls", len(got), err, calls)
			}
		} else if !errors.Is(err, io.ErrUnexpectedEOF) || calls != 0 || !bytes.Equal(got, login) {
			t.Fatalf("truncated at %d: got %d bytes, %v and %d calls", n, len(got), err, calls)
		}
	}
}

func TestFilterBoundsDeniedWork(t *testing.T) {
	login := filterTestLogin(key.NewNode().Public())
	packet := filterTestFrame(derp.FrameSendPacket, make([]byte, derp.KeyLen))
	stream := append(login, bytes.Repeat(packet, maxConsecutiveDrops+1)...)
	r := filterFrames(bufio.NewReader(bytes.NewReader(stream)), nil)
	if got, err := io.ReadAll(r); err == nil || !bytes.Equal(got, login) {
		t.Fatalf("failed to bound denied reads: %d bytes, %v", len(got), err)
	}
}

func TestMeshFrameBoundaries(t *testing.T) {
	src, dst := key.NewNode().Public(), key.NewNode().Public()
	login := filterTestLogin(key.NewNode().Public())
	watch := filterTestFrame(derp.FrameWatchConns, nil)
	body := dst.AppendTo(src.AppendTo(nil))
	packet := filterTestFrame(derp.FrameForwardPacket, append(body, make([]byte, derp.MaxPacketSize)...))
	header := func(n uint32) []byte { return binary.BigEndian.AppendUint32([]byte{byte(derp.FrameForwardPacket)}, n) }
	for _, tc := range []struct {
		name     string
		frames   [][]byte
		accepted int
	}{
		{"full", [][]byte{login, watch, packet}, 3},
		{"no watch", [][]byte{login, packet}, 1},
		{"watch twice", [][]byte{login, watch, watch}, 2},
		{"short", [][]byte{login, watch, header(2*derp.KeyLen - 1)}, 2},
		{"long", [][]byte{login, watch, header(2*derp.KeyLen + derp.MaxPacketSize + 1)}, 2},
		{"partial", [][]byte{login, watch, packet[:len(packet)-1]}, 2},
		{"close", [][]byte{login, watch, filterTestFrame(derp.FrameClosePeer, src.AppendTo(nil))}, 2},
		{"send", [][]byte{login, watch, filterTestFrame(derp.FrameSendPacket, body)}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := 0
			f := &frameFilter{r: bufio.NewReader(bytes.NewReader(bytes.Join(tc.frames, nil))), mesh: true, allowed: func(a, b key.NodePublic, size int) bool {
				n++
				if a != src || b != dst || size != derp.MaxPacketSize {
					t.Fatal("wrong original endpoints or size")
				}
				return true
			}}
			got, err := io.ReadAll(f)
			if (err == nil) != (tc.accepted == len(tc.frames)) || !bytes.Equal(got, bytes.Join(tc.frames[:tc.accepted], nil)) || n != max(0, tc.accepted-2) {
				t.Fatalf("read %d bytes with %d callbacks, error %v", len(got), n, err)
			}
		})
	}
}

func TestMeshRegistryRevocation(t *testing.T) {
	p := newPolicy(nil)
	server, client := key.NewNode().Public(), key.NewNode().Public()
	p.publishRegistry(map[key.NodePublic]bool{server: true}, time.Now())
	if !p.allowForward(server, client, 12) || !p.allowForward(client, server, 12) {
		t.Fatal("missing registry grant")
	}
	p.registry.Store(nil)
	if p.allowForward(client, server, 12) || p.allowForward(server, client, 12) {
		t.Fatal("stale registry grant")
	}
	if p.registered.in.Load()+p.registered.out.Load() != 0 || p.forwarded.Load() != 2 || p.denied.Load() != 2 {
		t.Fatal("incorrect forwarding counters")
	}
}
