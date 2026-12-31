//go:build (ios || (darwin && (qcat_macos || qcat_bridge_test))) && cgo

package main

/*
#define QCAT_IMPLEMENTATION
#include "QCat.h"
#include <stdlib.h>

static inline void showCode(QCPairingCode cb, uintptr_t context, char *code) {
    cb(context, code);
}
*/
import "C"

import (
	"context"
	"crypto/mldsa"
	"errors"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/mobile"
)

//export qc_discover_server
func qc_discover_server(id *C.char, saved *C.uint8_t, count C.int32_t) *C.char {
	pin := view(saved, count, config.MaxFile)
	if id == nil || (saved != nil || count != 0) && len(pin) == 0 {
		return encoded(nil, errors.New("Invalid discovery request."))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	return encoded(mobile.DiscoverServer(ctx, C.GoString(id), pin))
}

type pairingAttempt struct {
	ctx     context.Context
	cancel  context.CancelFunc
	started atomic.Bool
	armed   atomic.Bool
	confirm chan struct{}
}

// No Swift references are retained in this table. The joining thread owns
// the callback target until the blocking call returns, including on cancel.
var pairingAttempts sync.Map

//export qc_pairing_begin
func qc_pairing_begin() C.uint64_t {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	id := C.uint64_t(next.Add(1))
	pairingAttempts.Store(id, &pairingAttempt{ctx: ctx, cancel: cancel, confirm: make(chan struct{}, 1)})
	return id
}

//export qc_pairing_confirm
func qc_pairing_confirm(id C.uint64_t) C.int32_t {
	v, ok := pairingAttempts.Load(id)
	if !ok {
		return 0
	}
	a := v.(*pairingAttempt)
	if a.ctx.Err() != nil || !a.armed.CompareAndSwap(true, false) {
		return 0
	}
	a.confirm <- struct{}{}
	return 1
}

//export qc_pairing_cancel
func qc_pairing_cancel(id C.uint64_t) {
	if v, ok := pairingAttempts.LoadAndDelete(id); ok {
		v.(*pairingAttempt).cancel()
	}
}

//export qc_pairing_join
func qc_pairing_join(id C.uint64_t, invitation, device *C.char, p *C.uint8_t, n C.int32_t, token C.uintptr_t, sign C.QCKeyOperation, show C.QCPairingCode) *C.char {
	value, ok := pairingAttempts.Load(id)
	if !ok || !value.(*pairingAttempt).started.CompareAndSwap(false, true) {
		return encoded(nil, errors.New("This pairing request has ended."))
	}
	defer qc_pairing_cancel(id)
	if invitation == nil || device == nil || p == nil || n != mldsa.MLDSA87PublicKeySize || token == 0 || sign == nil || show == nil {
		return encoded(nil, errors.New("Invalid pairing request."))
	}
	name := C.GoString(device)
	if name != "Mac" && name != "iPhone" && name != "iPad" {
		return encoded(nil, errors.New("Invalid device type."))
	}
	a := value.(*pairingAttempt)
	ctx := a.ctx
	key := &swiftIdentity{pub: C.GoBytes(unsafe.Pointer(p), C.int(n)), context: token, op: sign}
	return encoded(mobile.JoinPairing(ctx, C.GoString(invitation), key, name, func(code string) {
		s := C.CString(code)
		defer C.free(unsafe.Pointer(s))
		a.armed.Store(true)
		C.showCode(show, token, s)
	}, a.confirm))
}
