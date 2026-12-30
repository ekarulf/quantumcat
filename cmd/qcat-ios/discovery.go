//go:build (ios || (darwin && (qcat_macos || qcat_bridge_test))) && cgo

package main

/*
#include <stdint.h>
*/
import "C"

import (
	"context"
	"errors"
	"time"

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
