package tailcat

import (
	"strconv"
	"testing"

	"go4.org/mem"
	"tailscale.com/types/key"
)

func TestMaxSessionsPerIdentity(t *testing.T) {
	for _, tc := range []struct{ limit, want int }{
		{-1, 0}, {0, 256}, {1, 0}, {15, 0}, {16, 16}, {4096, 4096}, {4097, 0},
	} {
		t.Run(strconv.Itoa(tc.limit), func(t *testing.T) {
			s := newBootstrapTestServer(t)
			s.MaxSessionsPerIdentity = tc.limit
			s.Bootstrap = func(key.NodePublic, []byte) ([]byte, *AuthenticatedPeer) { return nil, nil }
			err := s.Start()
			if tc.want == 0 {
				if err == nil {
					t.Fatalf("Start accepted limit %d", tc.limit)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := s.lb.maxSessionsPerIdentity; got != tc.want {
				t.Fatalf("effective limit = %d, want %d", got, tc.want)
			}
		})
	}
}

// Use the byte after the QCAT prefix as the authenticated identity in tests.
func newSessionTestServer(t *testing.T, limit int) (*Server, func(key.NodePublic, byte) bool) {
	t.Helper()
	s := newBootstrapTestServer(t)
	s.MaxSessionsPerIdentity = limit
	disco := make(map[key.NodePublic]key.DiscoPublic)
	installed := make(chan bool, 1)
	s.Bootstrap = func(src key.NodePublic, frame []byte) ([]byte, *AuthenticatedPeer) {
		if _, ok := disco[src]; !ok {
			disco[src] = key.NewDisco().Public()
		}
		return nil, &AuthenticatedPeer{
			Identity: [32]byte{frame[4]}, Disco: disco[src], PSK: NewPresharedKey(),
			Valid:     func() bool { return true },
			Installed: func(ok bool) { installed <- ok },
		}
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	return s, func(k key.NodePublic, id byte) bool {
		t.Helper()
		s.lb.onDERPRecv(1, k, append([]byte("QCAT"), id))
		return awaitBootstrapEvent(t, installed)
	}
}

func admitSessions(t *testing.T, admit func(key.NodePublic, byte) bool, id byte, count int) []key.NodePublic {
	t.Helper()
	nodes := make([]key.NodePublic, count)
	for i := range nodes {
		nodes[i] = key.NewNode().Public()
		if !admit(nodes[i], id) {
			t.Fatalf("session %d rejected", i+1)
		}
	}
	return nodes
}

func TestDefaultSessionLimit(t *testing.T) {
	s, admit := newSessionTestServer(t, 0)
	nodes := admitSessions(t, admit, 1, 256)
	if _, ok := s.lb.peerByIP(NodeAddress(nodes[0])); !ok {
		t.Fatal("first session evicted before exceeding 256 sessions")
	}
	next := key.NewNode().Public()
	if !admit(next, 1) {
		t.Fatal("257th session rejected")
	}
	if _, ok := s.lb.peerByIP(NodeAddress(nodes[0])); ok {
		t.Fatal("first session still installed after 257 admissions")
	}
	nodes[0] = next
	for _, k := range nodes {
		if got, ok := s.lb.peerByIP(NodeAddress(k)); !ok || got != k {
			t.Fatalf("missing route for %v", k)
		}
	}
}

func TestSessionLimitEvictsOldestWithinIdentity(t *testing.T) {
	s, admit := newSessionTestServer(t, MinSessionsPerIdentity)
	other := key.NewNode().Public()
	if !admit(other, 2) { // Oldest overall, but owned by another identity.
		t.Fatal("other identity rejected")
	}
	nodes := admitSessions(t, admit, 1, MinSessionsPerIdentity)
	first, second := nodes[0], nodes[1]
	if !admit(first, 1) { // Renewal makes second the oldest for identity 1.
		t.Fatal("renewal failed")
	}
	if _, ok := s.lb.peerByIP(NodeAddress(second)); !ok {
		t.Fatal("renewal evicted another session")
	}
	next := key.NewNode().Public()
	if !admit(next, 1) {
		t.Fatal("new session rejected at limit")
	}
	if _, ok := s.lb.peerByIP(NodeAddress(second)); ok {
		t.Fatal("evicted session still routable")
	}
	nodes[1] = next
	for _, k := range append(nodes, other) {
		if got, ok := s.lb.peerByIP(NodeAddress(k)); !ok || got != k {
			t.Errorf("missing route for retained session %v", k)
		}
	}
	s.lb.mu.Lock()
	defer s.lb.mu.Unlock()
	if _, ok := s.lb.peerPSKs[second]; ok {
		t.Error("evicted session retained its PSK")
	}
}

func TestClientAddressCollision(t *testing.T) {
	s, admit := newSessionTestServer(t, MinSessionsPerIdentity)
	collidingKey := func(k key.NodePublic) key.NodePublic {
		raw := k.Raw32()
		raw[10] ^= 1 // The first 10 bytes determine the address.
		return key.NodePublicFromRaw32(mem.B(raw[:]))
	}
	first := admitSessions(t, admit, 1, MinSessionsPerIdentity)[0]
	second := collidingKey(first)
	addr := NodeAddress(first)
	if admit(second, 1) || admit(collidingKey(s.lb.pub), 1) {
		t.Fatal("admitted a colliding address at the session limit")
	}
	if s.DisconnectClient(second) {
		t.Fatal("colliding key was installed")
	}
	if got, ok := s.lb.peerByIP(addr); !ok || got != first {
		t.Fatal("rejected collision displaced the original route")
	}
	if !s.DisconnectClient(first) || !admit(second, 1) {
		t.Fatal("address was not released on disconnect")
	}
	if got, ok := s.lb.peerByIP(addr); !ok || got != second {
		t.Fatal("new client did not receive the released address")
	}
}
