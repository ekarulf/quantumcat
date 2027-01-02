//go:build android && cgo

// Package main implements a small JNI boundary. Public descriptors and
// aggregate diagnostics use strings. Private seeds use short-lived buffers.
package main

/*
#include <stdlib.h>
#include <stdint.h>
int qWifiCheck(void *ref);
void qWifiRelease(void *ref);
*/
import "C"

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/ekarulf/quantumcat/internal/chromeproxy"
	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/discovery"
	"github.com/ekarulf/quantumcat/internal/mobile"
	"github.com/skip2/go-qrcode"
	"github.com/tailscale/wireguard-go/tun"
	"golang.org/x/sys/unix"
)

//export QGenerate
func QGenerate(dst *C.char, capacity C.int) C.int {
	seed, err := chromeproxy.Generate()
	defer clear(seed)
	if err != nil || len(seed) > int(capacity) {
		return 0
	}
	return C.int(copy(unsafe.Slice((*byte)(unsafe.Pointer(dst)), int(capacity)), seed))
}

//export QPublic
func QPublic(data *C.char, length C.int) *C.char {
	seed := C.GoBytes(unsafe.Pointer(data), length)
	defer clear(seed)
	public, err := chromeproxy.Public(seed)
	if err != nil {
		return nil
	}
	return C.CString(public)
}

//export QImportServer
func QImportServer(descriptor *C.char) *C.char {
	peer, err := mobile.ImportServer([]byte(C.GoString(descriptor)))
	if err != nil {
		return nil
	}
	return C.CString(string(peer.Descriptor))
}

//export QImportServers
func QImportServers(input *C.char) *C.char {
	// Parse the complete policy before Android's lenient JSONArray parser
	// sees it. Leave legacy arrays byte-for-byte intact unless a descriptor
	// supplies discovery metadata.
	data := []byte(C.GoString(input))
	var raw []json.RawMessage
	if len(data) > 4*config.MaxFile+5 || json.Unmarshal(data, &raw) != nil || len(raw) < 1 || len(raw) > 4 {
		return nil
	}
	changed := false
	for i, descriptor := range raw {
		var fields struct{ Relay json.RawMessage }
		if json.Unmarshal(descriptor, &fields) != nil {
			return nil
		}
		if fields.Relay != nil {
			peer, err := mobile.ImportServer(descriptor)
			if err != nil {
				return nil
			}
			raw[i] = peer.Descriptor
			changed = true
		}
	}
	if changed {
		var err error
		if data, err = json.Marshal(raw); err != nil {
			return nil
		}
	}
	if _, err := chromeproxy.Describe(string(data)); err != nil {
		return nil
	}
	return C.CString(string(data))
}

//export QDescribe
func QDescribe(servers *C.char) *C.char {
	description, err := chromeproxy.Describe(C.GoString(servers))
	if err != nil {
		return nil
	}
	return C.CString(description)
}

// JNI accepts only an identity, never a caller-selected network destination.
// A saved descriptor stays on this device and pins the keys for the lookup.
//
//export QServerQR
func QServerQR(peerID, saved *C.char, size *C.int) unsafe.Pointer {
	id := C.GoString(peerID)
	pin := C.GoString(saved)
	if pin == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if _, err := mobile.DiscoverServer(ctx, id, []byte(pin)); err != nil {
		return nil
	}
	link, err := discovery.URL(discovery.DefaultOrigin, id)
	if err != nil {
		return nil
	}
	image, err := qrcode.Encode(link, qrcode.Medium, 512)
	if err != nil {
		return nil
	}
	*size = C.int(len(image))
	return C.CBytes(image)
}

//export QDiscover
func QDiscover(peerID *C.char) *C.char {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	peer, err := mobile.DiscoverServer(ctx, C.GoString(peerID), nil)
	if err != nil {
		return nil
	}
	return C.CString(string(peer.Descriptor))
}

var pairings sync.Map

//export QNewPairing
func QNewPairing() C.int64_t {
	id := next.Add(1)
	pairings.Store(id, newPairing())
	return C.int64_t(id)
}

//export QRequestPairing
func QRequestPairing(id C.int64_t, data *C.char, length C.int, link *C.char) C.int {
	seed := C.GoBytes(unsafe.Pointer(data), length)
	defer clear(seed)
	if v, ok := pairings.Load(int64(id)); ok && v.(*pairing).start(seed, C.GoString(link), mobile.JoinPairing) {
		return 1
	}
	return 0
}

//export QConfirmPairing
func QConfirmPairing(id C.int64_t) C.int {
	if v, ok := pairings.Load(int64(id)); ok && v.(*pairing).confirmCode() {
		return 1
	}
	return 0
}

//export QPairingResult
func QPairingResult(id C.int64_t, approved C.int) *C.char {
	if v, ok := pairings.Load(int64(id)); ok {
		p := v.(*pairing)
		ch := p.code
		if approved != 0 {
			ch = p.server
		}
		if value := p.wait(ch); value != "" {
			return C.CString(value)
		}
	}
	return nil
}

//export QCancelPairing
func QCancelPairing(id C.int64_t) {
	if v, ok := pairings.LoadAndDelete(int64(id)); ok {
		v.(*pairing).cancel()
	}
}

type session struct {
	cancel  context.CancelFunc
	done    chan struct{}
	count   atomic.Int32
	home    atomic.Bool
	wifi    atomic.Bool
	direct  atomic.Int64
	packets packetCounts
	traffic chromeproxy.Diagnostics
	check   chromeproxy.ServerCheck
}

var sessions sync.Map
var next atomic.Int64

// A VPN can span multiple QStart/QStop pairs. Use a separate log for each
// service lifetime, even if an older service is still winding down.
var timelines sync.Map

//export QNewTimeline
func QNewTimeline() C.int64_t {
	id := next.Add(1)
	timelines.Store(id, new(chromeproxy.Timeline))
	return C.int64_t(id)
}

//export QEvent
func QEvent(id C.int64_t, kind, route C.int) {
	if t, ok := timelines.Load(int64(id)); ok {
		t.(*chromeproxy.Timeline).AndroidEvent(int(kind), int(route))
	}
}

//export QTimeline
func QTimeline(id C.int64_t, finish C.int) *C.char {
	var t any
	if finish != 0 {
		t, _ = timelines.LoadAndDelete(int64(id))
	} else {
		t, _ = timelines.Load(int64(id))
	}
	if t == nil {
		return C.CString("")
	}
	return C.CString(t.(*chromeproxy.Timeline).String())
}

//export QStart
func QStart(data *C.char, length C.int, configuration *C.char, host *C.char, fd C.int, network C.int64_t, wifi unsafe.Pointer, timeline C.int64_t) C.int64_t {
	addr, err := netip.ParseAddr(C.GoString(host))
	if err != nil || !addr.Is4() {
		return 0
	}
	servers := C.GoString(configuration)
	if _, err := chromeproxy.Describe(servers); err != nil {
		return 0
	}
	// The service retains the original TUN across network changes. Duplicate
	// the descriptor so cancellation wakes only this generation's packet I/O.
	dup, err := unix.FcntlInt(uintptr(fd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return 0
	}
	if err := unix.SetNonblock(dup, true); err != nil {
		unix.Close(dup)
		return 0
	}
	file := os.NewFile(uintptr(dup), "qcat-vpn")
	seed := C.GoBytes(unsafe.Pointer(data), length)
	ctx, cancel := context.WithCancel(context.Background())
	ctx = chromeproxy.WithAndroidNetwork(ctx, uint64(network))
	s := &session{cancel: cancel, done: make(chan struct{})}
	if t, ok := timelines.Load(int64(timeline)); ok {
		s.traffic.Timeline = t.(*chromeproxy.Timeline)
	}
	ctx = chromeproxy.WithDiagnostics(ctx, &s.traffic)
	ctx = chromeproxy.WithServerCheck(ctx, &s.check)
	s.direct.Store(-1)
	id := next.Add(1)
	sessions.Store(id, s)
	go func() {
		defer close(s.done)
		defer clear(seed)
		defer file.Close()
		defer cancel()
		var allowed func() bool
		if wifi != nil {
			defer C.qWifiRelease(wifi)
			allowed = func() bool { return ctx.Err() == nil && C.qWifiCheck(wifi) == 1 }
		}
		chromeproxy.RunWithWiFiStatus(ctx, seed, servers, addr, func(n int) { s.count.Store(int32(n)) }, s.home.Store, func(n int64) {
			// Concurrent successful dials may report in a different order.
			for old := s.direct.Load(); n > old; old = s.direct.Load() {
				if s.direct.CompareAndSwap(old, n) {
					break
				}
			}
		}, allowed, s.wifi.Store, func(parent context.Context, d tun.Device) error {
			return pump(parent, file, d, &s.packets)
		})
		s.count.Store(-1)
	}()
	return C.int64_t(id)
}

//export QReady
func QReady(id C.int64_t) C.int {
	if v, ok := sessions.Load(int64(id)); ok {
		return C.int(v.(*session).count.Load())
	}
	return -1
}

//export QHomeReady
func QHomeReady(id C.int64_t) C.int {
	if v, ok := sessions.Load(int64(id)); ok && v.(*session).home.Load() {
		return 1
	}
	return 0
}

//export QWiFiReady
func QWiFiReady(id C.int64_t) C.int {
	if v, ok := sessions.Load(int64(id)); ok && v.(*session).wifi.Load() {
		return 1
	}
	return 0
}

//export QDirectCount
func QDirectCount(id C.int64_t) C.int64_t {
	if v, ok := sessions.Load(int64(id)); ok {
		return C.int64_t(v.(*session).direct.Load())
	}
	return -1
}

//export QDiagnostics
func QDiagnostics(id C.int64_t) *C.char {
	v, ok := sessions.Load(int64(id))
	if !ok {
		return nil
	}
	s := v.(*session)
	// This allowlist deliberately excludes raw errors, server descriptors
	// and network identifiers. No connection attempts occur on a read.
	report := struct {
		chromeproxy.DiagnosticSnapshot
		In, Out, SYN, Oversize int64
		Direct                 int64
		Check                  string
	}{
		s.traffic.Snapshot(), s.packets.in.Load(), s.packets.out.Load(),
		s.packets.syn.Load(), s.packets.oversize.Load(),
		s.direct.Load(), s.check.Result(),
	}
	data, err := json.Marshal(report)
	if err != nil {
		return nil
	}
	return C.CString(string(data))
}

//export QCheckServers
func QCheckServers(id C.int64_t) C.int {
	if v, ok := sessions.Load(int64(id)); ok && v.(*session).check.Request() {
		return 1
	}
	return 0
}

//export QStop
func QStop(id C.int64_t) {
	if v, ok := sessions.LoadAndDelete(int64(id)); ok {
		s := v.(*session)
		s.cancel()
		<-s.done
	}
}
