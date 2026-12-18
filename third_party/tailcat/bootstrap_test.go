package tailcat

import (
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"tailscale.com/types/key"
)

func renewalRemote(src key.NodePublic) *net.TCPAddr {
	return net.TCPAddrFromAddrPort(netip.AddrPortFrom(NodeAddress(src), 12345))
}

func openTestRenewal(t *testing.T, s *Server, src key.NodePublic) (func([]byte) []byte, func()) {
	t.Helper()
	exchange, release, ok := s.OpenRenewal(renewalRemote(src))
	if !ok {
		t.Fatal("renewal refused for a live session")
	}
	t.Cleanup(release)
	return exchange, release
}

func TestRenewalStreamLimits(t *testing.T) {
	s, admit := newSessionTestServer(t, 0)
	nodes := admitSessions(t, admit, 1, maxRenewalStreams/maxRenewalStreamsPerPeer+1)
	for _, addr := range []net.Addr{nil, (*net.TCPAddr)(nil), &net.UDPAddr{IP: renewalRemote(nodes[0]).IP}, renewalRemote(key.NewNode().Public())} {
		if _, _, ok := s.OpenRenewal(addr); ok {
			t.Fatalf("admitted invalid remote %v", addr)
		}
	}
	var first func()
	for _, src := range nodes[:len(nodes)-1] {
		for range maxRenewalStreamsPerPeer {
			_, release := openTestRenewal(t, s, src)
			if first == nil {
				first = release
			}
		}
		if _, _, ok := s.OpenRenewal(renewalRemote(src)); ok {
			t.Fatal("exceeded per-node limit")
		}
	}
	last := nodes[len(nodes)-1]
	if _, _, ok := s.OpenRenewal(renewalRemote(last)); ok {
		t.Fatal("exceeded global limit")
	}
	first()
	first()
	openTestRenewal(t, s, last)
	if _, _, ok := s.OpenRenewal(renewalRemote(last)); ok {
		t.Fatal("duplicate release created an extra slot")
	}
}

func TestRenewalSharesBootstrapQueue(t *testing.T) {
	s := newBootstrapTestServer(t)
	client := key.NewNode().Public()
	disco := key.NewDisco().Public()
	installed := make(chan bool, 1)
	entered := make(chan struct{})
	continueWorker := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(continueWorker) })
	t.Cleanup(unblock)
	processed := make(chan byte, 8)
	s.ValidBootstrapFrame = func(p []byte) bool { return len(p) == 5 }
	s.Bootstrap = func(src key.NodePublic, p []byte) ([]byte, *AuthenticatedPeer) {
		if src != client {
			t.Errorf("wrong source %v", src)
		}
		switch p[4] {
		case 'a':
			return nil, &AuthenticatedPeer{Identity: client.Raw32(), Disco: disco, PSK: NewPresharedKey(),
				Valid: func() bool { return true }, Installed: func(ok bool) { installed <- ok }}
		case 'b':
			close(entered)
			<-continueWorker
		case 'r':
			return []byte("response"), nil
		default:
			processed <- p[4]
		}
		return nil, nil
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	s.lb.onDERPRecv(1, client, []byte("QCATa"))
	if !awaitBootstrapEvent(t, installed) {
		t.Fatal("admission rejected")
	}
	exchange, release := openTestRenewal(t, s, client)
	if exchange([]byte("XCATx")) != nil || exchange([]byte("QCATinvalid")) != nil {
		t.Fatal("accepted malformed stream input")
	}

	// Block the only worker, then fill the per-source queue from DERP.
	waiting := make(chan []byte, 1)
	go func() { waiting <- exchange([]byte("QCATb")) }()
	awaitBootstrapEvent(t, entered)
	for i := byte(0); i < 4; i++ {
		s.lb.onDERPRecv(1, client, append([]byte("QCAT"), i))
	}
	overflow := make(chan []byte, 1)
	go func() { overflow <- exchange([]byte("QCATr")) }()
	if awaitBootstrapEvent(t, overflow) != nil {
		t.Fatal("stream bypassed the DERP queue limit")
	}
	release()
	if awaitBootstrapEvent(t, waiting) != nil || exchange([]byte("QCATr")) != nil {
		t.Fatal("released stream returned a reply")
	}
	unblock()
	for i := byte(0); i < 4; i++ {
		if got := awaitBootstrapEvent(t, processed); got != i {
			t.Fatalf("worker processed %d, want %d", got, i)
		}
	}
	exchange, _ = openTestRenewal(t, s, client)
	if got := string(exchange([]byte("QCATr"))); got != "response" {
		t.Fatalf("worker failed after abandoned request: %q", got)
	}
}

func TestRenewalRemovalDuringBootstrap(t *testing.T) {
	for _, tc := range []struct {
		name   string
		derp   bool
		cached bool
	}{
		{name: "disconnect-DERP", derp: true},
		{name: "disconnect-stream"},
		{name: "revoke-cached", cached: true},
		{name: "expire-cached", cached: true},
		{name: "shutdown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newBootstrapTestServer(t)
			src := key.NewNode().Public()
			disco := key.NewDisco().Public()
			var live atomic.Bool
			live.Store(true)
			installed := make(chan bool, 2)
			invalidated := make(chan key.NodePublic, 4)
			s.BootstrapInvalidate = func(k key.NodePublic) { invalidated <- k }
			entered := make(chan struct{})
			resume := make(chan struct{})
			unblock := sync.OnceFunc(func() { close(resume) })
			t.Cleanup(unblock)
			s.Bootstrap = func(k key.NodePublic, p []byte) ([]byte, *AuthenticatedPeer) {
				if string(p) == "QCATrenew" {
					if identity, dk, active := s.BootstrapBinding(k); !active || identity != src.Raw32() || dk != disco {
						t.Error("missing active node binding")
					}
					close(entered)
					<-resume
					if tc.cached {
						return []byte("cached"), nil
					}
				}
				return []byte("installed"), &AuthenticatedPeer{
					Identity: src.Raw32(), Disco: disco, PSK: NewPresharedKey(),
					Valid: live.Load, Installed: func(ok bool) { installed <- ok },
				}
			}
			if err := s.Start(); err != nil {
				t.Fatal(err)
			}
			admit := func() {
				s.lb.onDERPRecv(1, src, []byte("QCATadmit"))
				if !awaitBootstrapEvent(t, installed) {
					t.Fatal("fresh admission rejected")
				}
			}
			admit()
			exchange, _ := openTestRenewal(t, s, src)
			result := make(chan []byte, 1)
			if tc.derp {
				s.lb.onDERPRecv(1, src, []byte("QCATrenew"))
			} else {
				go func() { result <- exchange([]byte("QCATrenew")) }()
			}
			awaitBootstrapEvent(t, entered)
			switch tc.name {
			case "shutdown":
				closed := make(chan struct{})
				go func() { s.Close(); close(closed) }()
				if awaitBootstrapEvent(t, result) != nil {
					t.Fatal("returned stream reply on shutdown")
				}
				unblock()
				awaitBootstrapEvent(t, closed)
				if awaitBootstrapEvent(t, installed) {
					t.Fatal("installed after shutdown")
				}
				return
			case "revoke-cached":
				s.UpdateAuthorization(func() { live.Store(false) })
			case "expire-cached":
				live.Store(false)
			default:
				if !s.DisconnectClient(src) {
					t.Fatal("missing client during callback")
				}
			}
			unblock()
			if !tc.derp && awaitBootstrapEvent(t, result) != nil {
				t.Fatal("released reply after session removal")
			}
			if !tc.cached && awaitBootstrapEvent(t, installed) {
				t.Fatal("renewal became a fresh admission")
			}
			if k := awaitBootstrapEvent(t, invalidated); k != src {
				t.Fatal("invalidated wrong peer")
			}
			if tc.name != "expire-cached" && awaitBootstrapEvent(t, invalidated) != src {
				t.Fatal("missed protocol state published after removal")
			}
			if _, _, ok := s.OpenRenewal(renewalRemote(src)); ok {
				t.Fatal("opened stream without valid session")
			}
			live.Store(true)
			admit()
			// Same WireGuard key, identity, disco, and address. The old stream
			// must still be rejected before the bootstrap callback.
			if exchange([]byte("QCATrenew")) != nil {
				t.Fatal("stale stream renewed a replacement installation")
			}
		})
	}
}
