//go:build (ios || (darwin && (qcat_macos || qcat_bridge_test))) && cgo

// The Apple apps and their packet extensions link this archive in separate processes.
package main

/*
#cgo CFLAGS: -I${SRCDIR}/../../ios/Bridge
#define QCAT_IMPLEMENTATION
#include "QCat.h"
#include <stdlib.h>

static inline int32_t invoke(QCKeyOperation cb, uintptr_t context, int32_t op,
        uint8_t *in, int32_t n, uint8_t *out, int32_t capacity) {
    return cb(context, op, in, n, out, capacity);
}
static inline void enqueue(QCRenewalOperation cb, uint64_t handle, uint64_t stream,
        int32_t op, uint8_t *data, int32_t n) {
    cb(handle, stream, op, data, n);
}
*/
import "C"

import (
	"context"
	"crypto/mldsa"
	"crypto/mlkem"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"runtime/debug"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider"
	"github.com/ekarulf/quantumcat/internal/mobile"
	"tailscale.com/net/netmon"
)

func main() {}

func encoded(value any, err error) *C.char {
	if err != nil {
		value = map[string]string{"error": err.Error()}
	}
	data, err := json.Marshal(value)
	if err != nil {
		return C.CString(`{"error":"Cannot encode qcat response"}`)
	}
	return C.CString(string(data))
}

//export qc_free
func qc_free(text *C.char) { C.free(unsafe.Pointer(text)) }

func view(p *C.uint8_t, n C.int32_t, maxSize int) []byte {
	if p == nil || n < 1 || int(n) > maxSize {
		return nil
	}
	return unsafe.Slice((*byte)(unsafe.Pointer(p)), int(n))
}

//export qc_local
func qc_local(p *C.uint8_t, n C.int32_t) *C.char {
	return encoded(mobile.Local(view(p, n, mldsa.MLDSA87PublicKeySize)))
}

//export qc_server
func qc_server(p *C.uint8_t, n C.int32_t) *C.char {
	return encoded(mobile.ParseServer(view(p, n, config.MaxFile)))
}

//export qc_import_server
func qc_import_server(p *C.uint8_t, n C.int32_t) *C.char {
	return encoded(mobile.ImportServer(view(p, n, config.MaxFile)))
}

type swiftIdentity struct {
	pub     []byte
	context C.uintptr_t
	op      C.QCKeyOperation
}

func (k *swiftIdentity) call(ctx context.Context, op C.int32_t, input []byte, size int) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	out := make([]byte, size)
	count := C.invoke(k.op, k.context, op, (*C.uint8_t)(unsafe.SliceData(input)), C.int32_t(len(input)),
		(*C.uint8_t)(unsafe.SliceData(out)), C.int32_t(len(out)))
	if int(count) != size {
		clear(out)
		return nil, errors.New("CryptoKit operation failed, check device key availability")
	}
	return out, nil
}

func (k *swiftIdentity) PublicKey(ctx context.Context) ([]byte, error) { return k.pub, ctx.Err() }
func (k *swiftIdentity) Sign(ctx context.Context, label string, msg []byte) ([]byte, error) {
	if len(label) > 255 {
		return nil, errors.New("context too long")
	}
	request := append([]byte{byte(len(label))}, label...)
	return k.call(ctx, C.QCSign, append(request, msg...), mldsa.MLDSA87SignatureSize)
}

type swiftKEM struct {
	owner *swiftIdentity
	pub   []byte
	once  sync.Once
}

func (k *swiftIdentity) newKEM(ctx context.Context) (provider.KEM, error) {
	pub, err := k.call(ctx, C.QCNewKEM, nil, mlkem.EncapsulationKeySize1024)
	if err != nil {
		return nil, err
	}
	return &swiftKEM{owner: k, pub: pub}, nil
}
func (k *swiftKEM) PublicKey(ctx context.Context) ([]byte, error) { return k.pub, ctx.Err() }
func (k *swiftKEM) Decapsulate(ctx context.Context, ct []byte) ([]byte, error) {
	return k.owner.call(ctx, C.QCDecapsulate, ct, mlkem.SharedKeySize)
}
func (k *swiftKEM) Destroy() {
	k.once.Do(func() { _, _ = k.owner.call(context.Background(), C.QCDestroyKEM, nil, 0) })
}

// Handles can outlive Swift completion blocks. Removing a handle invalidates
// future calls without racing an in-flight packet or retaining a Go pointer in C.
var sessions sync.Map
var next atomic.Uint64

func lookup(id C.uint64_t) *mobile.Session {
	v, _ := sessions.Load(id)
	s, _ := v.(*mobile.Session)
	return s
}

//export qc_open
func qc_open(path, peer, local *C.char, p *C.uint8_t, n C.int32_t, token C.uintptr_t, op C.QCKeyOperation, renew C.QCRenewalOperation) *C.char {
	if n != mldsa.MLDSA87PublicKeySize || p == nil || op == nil || token == 0 {
		return encoded(nil, errors.New("invalid device identity"))
	}
	// Match the CLI even when the extension inherits a debug environment.
	if os.Getenv("SSLKEYLOGFILE") != "" {
		if err := os.Unsetenv("SSLKEYLOGFILE"); err != nil {
			return encoded(nil, errors.New("cannot disable TLS key logging"))
		}
	}
	// All peers share this process-wide Go memory target. Keep the iOS
	// budget small, but leave room on macOS for several active tunnels
	// without continuously tracing the heap during bulk transfers.
	var limit int64 = 24 << 20
	if runtime.GOOS == "darwin" {
		limit = 64 << 20
	}
	debug.SetMemoryLimit(limit)
	key := &swiftIdentity{pub: C.GoBytes(unsafe.Pointer(p), C.int(n)), context: token, op: op}
	s, err := mobile.New(key, key.newKEM, C.GoString(path), C.GoString(peer), C.GoString(local))
	if err != nil {
		return encoded(nil, err)
	}
	id := C.uint64_t(next.Add(1))
	if renew != nil {
		if err := s.SetRenewalDialer(func(stream uint64, op mobile.RenewalOp, data []byte) {
			C.enqueue(renew, id, C.uint64_t(stream), C.int32_t(op),
				(*C.uint8_t)(unsafe.SliceData(data)), C.int32_t(len(data)))
		}); err != nil {
			s.Close()
			return encoded(nil, err)
		}
	}
	sessions.Store(id, s)
	return encoded(map[string]any{"handle": uint64(id), "local": s.LocalAddress, "remote": s.RemoteAddress, "name": s.PeerName}, nil)
}

//export qc_renewal_result
func qc_renewal_result(id, stream C.uint64_t, op C.int32_t, p *C.uint8_t, n C.int32_t) {
	if s := lookup(id); s != nil {
		s.RenewalResult(uint64(stream), mobile.RenewalOp(op), view(p, n, mobile.RenewalBuffer))
	}
}

//export qc_set_system_address
func qc_set_system_address(id C.uint64_t, address *C.char) *C.char {
	s := lookup(id)
	if s == nil || address == nil {
		return C.CString("invalid packet session")
	}
	if err := s.SetSystemAddress(C.GoString(address)); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

//export qc_start
func qc_start(id C.uint64_t) *C.char {
	s := lookup(id)
	if s == nil {
		return C.CString("tunnel closed")
	}
	if err := s.Start(); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

//export qc_cancel
func qc_cancel(id C.uint64_t) {
	if s := lookup(id); s != nil {
		s.Cancel()
	}
}

//export qc_close
func qc_close(id C.uint64_t) {
	if s, ok := sessions.LoadAndDelete(id); ok {
		s.(*mobile.Session).Close()
	}
}

//export qc_network
func qc_network(id C.uint64_t, iface *C.char, refresh C.int32_t) {
	if s := lookup(id); s != nil {
		netmon.UpdateLastKnownDefaultRouteInterface(C.GoString(iface))
		if refresh != 0 {
			s.NetworkChanged()
		}
	}
}

//export qc_request_renewal
func qc_request_renewal(id C.uint64_t) {
	if s := lookup(id); s != nil {
		s.RequestRenewal()
	}
}

//export qc_last_renewal
func qc_last_renewal(id C.uint64_t) C.int64_t {
	if s := lookup(id); s != nil {
		return C.int64_t(s.LastRenewal())
	}
	return 0
}

//export qc_direct_attempts
func qc_direct_attempts(id C.uint64_t) C.int64_t {
	if s := lookup(id); s != nil {
		return C.int64_t(s.DirectAttempts())
	}
	return 0
}

//export qc_ping6
func qc_ping6(id C.uint64_t) C.double {
	if s := lookup(id); s != nil {
		rtt, err := s.Ping6()
		if err == nil {
			return C.double(float64(rtt) / float64(time.Millisecond))
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return -1
		}
	}
	return -2
}

//export qc_send
func qc_send(id C.uint64_t, p *C.uint8_t, n C.int32_t) {
	if s := lookup(id); s != nil {
		s.Send(view(p, n, mobile.MTU))
	}
}

//export qc_receive_capacity
func qc_receive_capacity() C.int32_t { return mobile.ReceiveMTU }

//export qc_receive
func qc_receive(id C.uint64_t, p *C.uint8_t, n C.int32_t) C.int32_t {
	if s := lookup(id); s != nil && p != nil && n >= mobile.ReceiveMTU {
		return C.int32_t(s.Receive(view(p, mobile.ReceiveMTU, mobile.ReceiveMTU)))
	}
	return 0
}

//export qc_status
func qc_status(id C.uint64_t) *C.char {
	if s := lookup(id); s != nil {
		return C.CString(s.Status())
	}
	return C.CString("Disconnected")
}

//export qc_session_status
func qc_session_status(id C.uint64_t) *C.char {
	if s := lookup(id); s != nil {
		return encoded(s.Snapshot(), nil)
	}
	return encoded(mobile.SessionStatus{State: "Disconnected"}, nil)
}
