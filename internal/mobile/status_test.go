package mobile

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
)

func TestSessionStatusJSON(t *testing.T) {
	node := key.NewNode().Public()
	p := &ipnstate.PeerStatus{
		CurAddr: "192.0.2.2:1234", Relay: "sea", Active: true,
		RxBytes: 9007199254740993, TxBytes: 2048, InMagicSock: true, InEngine: true,
		LastWrite: time.Unix(1700000000, 250000000), LastHandshake: time.Unix(1699999999, 0),
	}
	st := &ipnstate.Status{
		Self: &ipnstate.PeerStatus{Addrs: []string{"192.0.2.1:5678"}, Relay: "ord"},
		Peer: map[key.NodePublic]*ipnstate.PeerStatus{node: p},
	}
	// Check the names Swift decodes and that large counters remain exact.
	got, err := json.Marshal(sessionStatus(st))
	check(t, err)
	want := `{"state":"Direct","transport":{"path":"direct","publicKey":"` + node.String() +
		`","currentAddress":"192.0.2.2:1234","relay":"sea","active":true,"rxBytes":9007199254740993,"txBytes":2048,` +
		`"lastWrite":1700000000.25,"lastHandshake":1699999999,"inMagicSock":true,"inEngine":true,"localAddresses":["192.0.2.1:5678"],"localRelay":"ord"}}`
	if string(got) != want {
		t.Fatalf("session status = %s, want %s", got, want)
	}
	st.Self = nil
	*p = ipnstate.PeerStatus{PeerRelay: "via"}
	got, err = json.Marshal(sessionStatus(st))
	check(t, err)
	want = `{"state":"Peer relay","transport":{"path":"peer-relay","publicKey":"` + node.String() +
		`","peerRelay":"via","active":false,"rxBytes":0,"txBytes":0,"inMagicSock":false,"inEngine":false}}`
	if string(got) != want {
		t.Fatalf("session status with no timestamps = %s, want %s", got, want)
	}
}

func TestSessionStatusPathAndActivity(t *testing.T) {
	p := &ipnstate.PeerStatus{Relay: "sea", InMagicSock: true}
	st := &ipnstate.Status{Peer: map[key.NodePublic]*ipnstate.PeerStatus{key.NewNode().Public(): p}}
	assertStatus := func(state, path string) {
		t.Helper()
		got := sessionStatus(st)
		if got.State != state || got.Transport == nil || got.Transport.Path != path {
			t.Fatalf("state %q, transport %+v, want %q via %q", got.State, got.Transport, state, path)
		}
	}
	assertStatus("Connecting", "unknown")
	p.LastWrite = time.Unix(1700000000, 0)
	p.Active = true
	assertStatus("DERP relay", "derp")
	p.Active = false
	assertStatus("Idle", "derp")
	p.CurAddr = "192.0.2.1:1234"
	assertStatus("Idle", "direct")
}

func TestSessionStatusUnavailable(t *testing.T) {
	for _, st := range []*ipnstate.Status{nil, {}, {Peer: map[key.NodePublic]*ipnstate.PeerStatus{key.NewNode().Public(): nil}}} {
		if got := sessionStatus(st); got != (SessionStatus{State: "Connecting"}) {
			t.Fatalf("status without a peer = %+v", got)
		}
	}
	// A nil client ensures status polling never waits on the engine during recovery or shutdown.
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &Session{ctx: ctx}
	s.recovering.Store(true)
	if got := s.Snapshot(); got != (SessionStatus{State: "Recovering"}) {
		t.Fatalf("recovery status = %+v", got)
	}
	cancel()
	got, err := json.Marshal(s.Snapshot())
	check(t, err)
	if string(got) != `{"state":"Disconnected"}` {
		t.Fatalf("disconnected status = %s", got)
	}
}
