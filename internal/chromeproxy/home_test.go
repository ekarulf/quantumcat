package chromeproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
)

func homeConfig(t *testing.T, server config.Peer, ip string, ordinary ...config.Peer) string {
	t.Helper()
	data, err := json.Marshal(map[string]any{"servers": ordinary,
		"home": map[string]any{"server": server, "lanAddress": ip}})
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestHomeConfig(t *testing.T) {
	home, info := descriptor(t, "local")
	first, _ := descriptor(t, "first")
	second, _ := descriptor(t, "second")
	third, _ := descriptor(t, "third")
	fourth, _ := descriptor(t, "fourth")
	const ip = "10.71.4.12"
	raw := homeConfig(t, home, ip, first, second, third)
	description, err := Describe(raw)
	want := "first " + first.PeerID + "\nsecond " + second.PeerID + "\nthird " + third.PeerID + "\nHome · local " + home.PeerID
	if err != nil || description != want {
		t.Fatalf("wrong display order: %v", err)
	}
	list, err := parseServers(raw)
	if err != nil || list.home == nil || list.home.node != info.ServerPublic.NodePublic || list.home.ip != netip.MustParseAddr(ip) || len(list.peers) != 4 ||
		list.peers[0].PeerID != home.PeerID || list.peers[1].PeerID != first.PeerID || list.peers[3].PeerID != third.PeerID {
		t.Fatalf("invalid home or fallback pins: %v", err)
	}
	for _, badIP := range []string{"", "example.invalid", "192.0.2.1", "100.64.0.1", "127.0.0.1", "169.254.1.2", "10.1.2.3/32", "10.1.2.3:443", "fd00::4", "::ffff:10.1.2.3"} {
		if _, err := Describe(homeConfig(t, home, badIP, first)); err == nil {
			t.Errorf("accepted LAN address %q", badIP)
		}
	}
	for name, invalid := range map[string]string{
		"no ordinary":    homeConfig(t, home, ip),
		"too many":       homeConfig(t, home, ip, first, second, third, fourth),
		"duplicate home": homeConfig(t, home, ip, first, home),
		"bad pin":        homeConfig(t, config.Peer{}, ip, first),
		"missing home":   `{"servers":` + encode(t, first) + `}`,
		"unknown":        strings.Replace(raw, `"home":`, `"direct":true,"home":`, 1),
		"trailing":       raw + " null",
	} {
		if _, err := Describe(invalid); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	seed, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var counts []int
	var flags []bool
	err = RunWithHomeStatus(ctx, seed, homeConfig(t, home, ip, first), netip.MustParseAddr("192.0.2.2"),
		func(n int) { counts = append(counts, n); cancel() }, func(home bool) { flags = append(flags, home) }, waitForClose(t))
	if !errors.Is(err, context.Canceled) || !slices.Equal(counts, []int{0}) || !slices.Equal(flags, []bool{false}) ||
		!bytes.Equal(seed, make([]byte, len(seed))) {
		t.Fatalf("unexpected initial status or seed lifetime: %v, %v, %v", counts, flags, err)
	}
}

func routeStatus(node key.NodePublic, endpoint string) *ipnstate.Status {
	return &ipnstate.Status{Peer: map[key.NodePublic]*ipnstate.PeerStatus{
		node: {CurAddr: endpoint, Relay: "test", InMagicSock: true},
	}}
}

func TestHomeTarget(t *testing.T) {
	target := homeTarget{node: key.NewNode().Public(), ip: netip.MustParseAddr("10.11.12.13")}
	const direct = "10.11.12.13:4321"
	if !target.matches(routeStatus(target.node, direct)) {
		t.Fatal("direct path with a DERP region should be eligible")
	}
	for _, endpoint := range []string{"", "invalid", "192.0.2.3:443", "10.11.12.14:4321", "[::ffff:10.11.12.13]:4321", "10.11.12.13:0"} {
		if target.matches(routeStatus(target.node, endpoint)) {
			t.Errorf("accepted %q", endpoint)
		}
	}
	peerRelay := routeStatus(target.node, direct)
	peerRelay.Peer[target.node].PeerRelay = "relay"
	if target.matches(nil) || target.matches(peerRelay) || target.matches(routeStatus(key.NewNode().Public(), direct)) {
		t.Fatal("missing, relayed or wrong peer accepted")
	}
}

type fakeHome struct {
	status atomic.Pointer[ipnstate.Status]
	dial   func() (net.Conn, error)
}

func (c *fakeHome) Status() *ipnstate.Status { return c.status.Load() }
func (c *fakeHome) DialTCPPort(ctx context.Context, port uint16) (net.Conn, error) {
	if port != Port {
		return nil, errors.New("unexpected port")
	}
	return c.dial()
}

func TestHomePathChecksBothSidesOfDial(t *testing.T) {
	target := homeTarget{node: key.NewNode().Public(), ip: netip.MustParseAddr("172.20.0.5")}
	lan := routeStatus(target.node, "172.20.0.5:2345")
	c := &fakeHome{}
	c.status.Store(lan)
	var current Peer
	gate := &homeGate{ctx: t.Context(), target: target, client: c, publish: func(p Peer) { current = p }}
	gate.setOnline(true)
	defer gate.setOnline(false)
	stale := current
	c.status.Store(nil)
	if _, err := current.DialTCPPort(t.Context(), Port); !errors.Is(err, errHomePath) || current != nil {
		t.Fatal("stale LAN path reached dialer")
	}
	c.status.Store(lan)
	gate.setOnline(true)
	if _, err := stale.DialTCPPort(t.Context(), Port); !errors.Is(err, errHomePath) {
		t.Fatal("stale path revived")
	}
	stream, server := net.Pipe()
	defer server.Close()
	c.dial = func() (net.Conn, error) { c.status.Store(routeStatus(target.node, "")); return stream, nil }
	if _, err := current.DialTCPPort(t.Context(), Port); !errors.Is(err, errHomePath) || current != nil {
		t.Fatal("accepted relay switch during dial")
	}
	if err := server.SetReadDeadline(time.Now().Add(time.Second)); err == nil {
		if _, err := server.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatal("stream remained open")
		}
	} else if !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
}

func TestHomeWatch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		target := homeTarget{node: key.NewNode().Public(), ip: netip.MustParseAddr("10.0.2.7")}
		lan := routeStatus(target.node, "10.0.2.7:6789")
		c := &fakeHome{}
		c.status.Store(routeStatus(target.node, ""))
		var counts []int
		var flags []bool
		pool := peerPool{slots: make([]Peer, 3), ready: func(n int) { counts = append(counts, n) }, homeReady: func(b bool) { flags = append(flags, b) }}
		gate := &homeGate{ctx: ctx, target: target, client: c, publish: func(p Peer) { pool.set(0, p) }}
		gate.setOnline(true)
		go gate.watch()
		synctest.Wait()
		if len(pool.candidates()) != 0 || len(counts) != 0 {
			t.Fatal("only home was authenticated via DERP")
		}
		first, last := &offlinePeer{}, &offlinePeer{}
		pool.set(2, last)
		pool.set(1, first)
		if !slices.Equal(pool.candidates(), []Peer{first, last}) {
			t.Fatal("incorrect ordinary order")
		}
		c.status.Store(lan)
		synctest.Sleep(3 * time.Second)
		snapshot := pool.candidates()
		if len(snapshot) != 3 || snapshot[0] != gate.active || !slices.Equal(snapshot[1:], []Peer{first, last}) {
			t.Fatal("direct LAN did not take priority")
		}
		stream, server := net.Pipe()
		defer server.Close()
		c.dial = func() (net.Conn, error) { return stream, nil }
		browser, frontend := net.Pipe()
		defer browser.Close()
		go forward(ctx, frontend, snapshot)
		go browser.Write([]byte("a"))
		var b [1]byte
		if _, err := io.ReadFull(server, b[:]); err != nil || b[0] != 'a' {
			t.Fatal("no traffic over home stream")
		}
		synctest.Wait()
		c.status.Store(routeStatus(target.node, "203.0.113.2:6789"))
		synctest.Sleep(3 * time.Second)
		if _, err := browser.Read(b[:]); !errors.Is(err, io.EOF) {
			t.Fatalf("browser not closed: %v", err)
		}
		if _, err := server.Read(b[:]); !errors.Is(err, io.EOF) {
			t.Fatalf("home stream not closed: %v", err)
		}
		if first.calls.Load() != 0 || last.calls.Load() != 0 {
			t.Fatal("replayed an established stream")
		}
		if !slices.Equal(pool.candidates(), []Peer{first, last}) {
			t.Fatal("public direct path used as fallback")
		}
		c.status.Store(lan)
		synctest.Sleep(3 * time.Second)
		gate.setOnline(false)
		synctest.Sleep(3 * time.Second)
		if !slices.Equal(counts, []int{1, 2, 3, 2, 3, 2}) || !slices.Equal(flags, []bool{true, false, true, false}) {
			t.Fatalf("wrong readiness transitions: %v %v", counts, flags)
		}
	})
}
