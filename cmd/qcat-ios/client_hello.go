//go:build (ios || (darwin && (qcat_macos || qcat_bridge_test))) && cgo

package main

/*
#include <stdint.h>
*/
import "C"

import (
	"time"

	"github.com/ekarulf/quantumcat/internal/protocol"
)

//export qc_check_client_hello
func qc_check_client_hello(msg *C.uint8_t, count C.int32_t, localID, serverID *C.char) C.int32_t {
	if localID == nil || serverID == nil {
		return 0
	}
	local, server := C.GoString(localID), C.GoString(serverID)
	client, err := protocol.ParseID(local)
	if err != nil || client.String() != local {
		return 0
	}
	peer, err := protocol.ParseID(server)
	if err != nil || peer.String() != server {
		return 0
	}
	if protocol.ValidClientHelloForSigning(view(msg, count, protocol.MaxPacket), client, peer, time.Now()) {
		return 1
	}
	return 0
}
