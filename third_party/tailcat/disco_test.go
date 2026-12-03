// Copyright (c) Tailscale Inc & contributors
// SPDX-License-Identifier: BSD-3-Clause

package tailcat

import (
	"testing"

	"tailscale.com/types/key"
)

// TestMeowInstance checks the optional instance ID after the keys in a
// meow ping, including that a ping without one, from a client older than
// v0.9.0, reads as the zero ID.
func TestMeowInstance(t *testing.T) {
	nodeKey := key.NewNode().Public()
	discoKey := key.NewDisco().Public()
	old := EncodeMeowPing(nodeKey, discoKey)
	if got := parseMeowInstance(old); got != (meowInstanceID{}) {
		t.Errorf("instance ID of a ping without one = %x; want zero", got)
	}

	id := meowInstanceID{1, 2, 3, 4, 5, 6, 7, 8}
	pkt := appendMeowInstance(EncodeMeowPing(nodeKey, discoKey), id)
	if got := parseMeowInstance(pkt); got != id {
		t.Errorf("instance ID = %x; want %x", got, id)
	}
	// ParseMeowPing, as in servers older than v0.9.0, must still accept
	// the longer ping.
	gotNode, gotDisco, ok := ParseMeowPing(pkt)
	if !ok || gotNode != nodeKey || gotDisco != discoKey {
		t.Errorf("ParseMeowPing of a ping with an instance ID = %v, %v, %v", gotNode, gotDisco, ok)
	}
	// A truncated instance ID reads as none.
	if got := parseMeowInstance(pkt[:len(pkt)-1]); got != (meowInstanceID{}) {
		t.Errorf("instance ID of a truncated ping = %x; want zero", got)
	}
}
