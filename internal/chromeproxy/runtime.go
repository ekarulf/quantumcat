package chromeproxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/mobile"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/transport"
	jsonv2 "github.com/go-json-experiment/json"
	"github.com/tailscale/tailcat"
	"github.com/tailscale/wireguard-go/tun"
)

// Generate returns the private seed for wrapping with Android Keystore.
// The caller must erase its copy after use.
func Generate() ([]byte, error) {
	id, err := software.Generate()
	if err != nil {
		return nil, err
	}
	defer id.Destroy()
	return id.Bytes(), nil
}

// Public exports a standard public .qpeer descriptor for the administrator.
func Public(seed []byte) (string, error) {
	id, err := software.Load(seed)
	if err != nil {
		return "", errors.New("invalid device identity")
	}
	defer id.Destroy()
	pub, err := id.PublicKey(context.Background())
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(config.Peer{
		Version: config.PeerVersion, Name: "chromebook",
		PeerID: protocol.ID(pub).String(), PublicKey: pub,
	})
	return string(b), err
}

const (
	maxServers       = 4
	maxDirectDevices = 64
)

type serverList struct {
	// Dial order. If present, the home peer always occupies the first
	// slot, and is published there only through the LAN eligibility gate.
	peers         []config.Peer
	home          *homeTarget
	directDevices map[protocol.PeerID]bool
}

// The legacy single-device grant and the shared list are mutually exclusive.
// Treat an explicit null, an invalid entry or a duplicate as a policy error.
func parseDirectDevices(single, multiple json.RawMessage) (map[protocol.PeerID]bool, error) {
	invalid := errors.New("expected one device peer ID or a distinct list of 1–64 IDs")
	var devices []string
	switch {
	case single != nil && multiple != nil:
		return nil, invalid
	case single != nil:
		var device string
		if json.Unmarshal(single, &device) != nil {
			return nil, invalid
		}
		devices = []string{device}
	case multiple != nil:
		if json.Unmarshal(multiple, &devices) != nil || len(devices) == 0 || len(devices) > maxDirectDevices {
			return nil, invalid
		}
	default:
		return nil, nil
	}
	pins := make(map[protocol.PeerID]bool, len(devices))
	for _, device := range devices {
		pin, err := protocol.ParseID(device)
		if err != nil || pin.String() != device || pins[pin] {
			return nil, invalid
		}
		pins[pin] = true
	}
	return pins, nil
}

// Parse the same immutable pins for display and connection. The Android
// service must cancel Run when the active network or approved list changes.
func parseServers(servers string) (serverList, error) {
	invalid := errors.New("invalid server list")
	var list serverList
	var raw []json.RawMessage
	if len(servers) > maxServers*config.MaxFile+1024+maxDirectDevices*64 {
		return serverList{}, invalid
	}
	if strings.HasPrefix(strings.TrimSpace(servers), "{") {
		var policy struct {
			Servers []json.RawMessage `json:"servers"`
			Home    struct {
				Server        json.RawMessage `json:"server"`
				Address       string          `json:"lanAddress"`
				DirectFor     json.RawMessage `json:"directFor"`
				DirectDevices json.RawMessage `json:"directDevices"`
			} `json:"home"`
		}
		// A managed authorization must have one unambiguous interpretation.
		// Reject duplicate keys, case variations and unknown policy fields.
		if jsonv2.Unmarshal([]byte(servers), &policy, jsonv2.RejectUnknownMembers(true)) != nil ||
			len(policy.Servers) < 1 || len(policy.Servers) >= maxServers {
			return serverList{}, invalid
		}
		ip, err := netip.ParseAddr(policy.Home.Address)
		if err != nil || !ip.Is4() || !ip.IsPrivate() {
			return serverList{}, errors.New("expected a private IPv4 home address")
		}
		list.home = &homeTarget{ip: ip}
		list.directDevices, err = parseDirectDevices(policy.Home.DirectFor, policy.Home.DirectDevices)
		if err != nil {
			return serverList{}, err
		}
		raw = append([]json.RawMessage{policy.Home.Server}, policy.Servers...)
	} else if len(servers) > maxServers*config.MaxFile+maxServers+1 ||
		json.Unmarshal([]byte(servers), &raw) != nil || len(raw) < 1 || len(raw) > maxServers {
		return serverList{}, errors.New("expected 1–4 server descriptors")
	}
	list.peers = make([]config.Peer, len(raw))
	seen := make(map[string]bool)
	for i, descriptor := range raw {
		server, err := mobile.ParseServer(descriptor)
		if err != nil || json.Unmarshal(server.Descriptor, &list.peers[i]) != nil {
			// Neither raw parser errors nor untrusted endpoint fields belong
			// in the app's notifications or logs.
			return serverList{}, errors.New("invalid server descriptor")
		}
		if seen[server.PeerID] {
			return serverList{}, errors.New("duplicate server identity")
		}
		seen[server.PeerID] = true
	}
	if list.home != nil {
		info, err := tailcat.ParseAddr(list.peers[0].Endpoint)
		if err != nil {
			return serverList{}, invalid
		}
		list.home.node = info.ServerPublic.NodePublic
	}
	return list, nil
}

// Describe returns the name and full identity of every server, one per line.
func Describe(servers string) (string, error) {
	list, err := parseServers(servers)
	if err != nil {
		return "", err
	}
	var lines []string
	var home string
	for i, peer := range list.peers {
		line := peer.Name + " " + peer.PeerID
		if i == 0 && list.home != nil {
			home = "Home · " + line
		} else {
			lines = append(lines, line)
		}
	}
	if home != "" {
		lines = append(lines, home)
	}
	return strings.Join(lines, "\n"), nil
}

// Run consumes and erases seed. It owns the interface and clients. ready must
// return promptly and reports eligible qcat paths, not HTTP availability.
// The pump must stop its platform I/O when canceled. Device.Close unblocks Read.
func Run(ctx context.Context, seed []byte, servers string, address netip.Addr, ready func(int), pump func(context.Context, tun.Device) error) error {
	return RunWithHomeStatus(ctx, seed, servers, address, ready, nil, pump)
}

// RunWithHomeStatus additionally reports whether the home server is eligible.
// It starts false, and a relayed home server never contributes to ready.
func RunWithHomeStatus(ctx context.Context, seed []byte, servers string, address netip.Addr, ready func(int), homeReady func(bool), pump func(context.Context, tun.Device) error) error {
	return RunWithDirectStatus(ctx, seed, servers, address, ready, homeReady, nil, pump)
}

// RunWithDirectStatus reports successful direct dials only on devices named
// by the policy. A zero count distinguishes them from unapproved devices.
func RunWithDirectStatus(ctx context.Context, seed []byte, servers string, address netip.Addr, ready func(int), homeReady func(bool), directCount func(int64), pump func(context.Context, tun.Device) error) error {
	return RunWithWiFiStatus(ctx, seed, servers, address, ready, homeReady, directCount, nil, nil, pump)
}

// RunWithWiFiStatus can serve an approved device directly on a trusted Wi-Fi
// network without a reachable home peer. The platform owns the exact name
// checks, must return false when uncertain and restart Run on network change.
// wifiReady is independent of the count of eligible qcat servers.
func RunWithWiFiStatus(ctx context.Context, seed []byte, servers string, address netip.Addr, ready func(int), homeReady func(bool), directCount func(int64), wifiAllowed func() bool, wifiReady func(bool), pump func(context.Context, tun.Device) error) error {
	list, err := parseServers(servers)
	if err != nil {
		clear(seed)
		return err
	}
	id, err := software.Load(seed)
	clear(seed)
	if err != nil {
		return errors.New("invalid device identity")
	}
	defer id.Destroy()
	return runWithWiFiStatus(ctx, id, list, address, ready, homeReady, directCount, wifiAllowed, wifiReady, pump)
}

func run(ctx context.Context, id *software.Identity, list serverList, address netip.Addr, ready func(int), homeReady func(bool), pump func(context.Context, tun.Device) error) error {
	return runWithWiFiStatus(ctx, id, list, address, ready, homeReady, nil, nil, nil, pump)
}

func runWithWiFiStatus(ctx context.Context, id *software.Identity, list serverList, address netip.Addr, ready func(int), homeReady func(bool), directCount func(int64), wifiAllowed func() bool, wifiReady func(bool), pump func(context.Context, tun.Device) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if pump == nil {
		return errors.New("missing packet pump")
	}
	direct := list.allowsDirect(ctx, id)
	front, err := Open(address)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	// Publish the initial Wi-Fi decision before the first direct count.
	// Android uses that count as the ready marker. During the JNI call to
	// check Wi-Fi, false would otherwise look like a revoked approval.
	wifi := newWiFiPath(ctx, direct, wifiAllowed, wifiReady)
	if direct && directCount != nil {
		var counter atomic.Int64
		directCount(0)
		front.onDirect = func() { directCount(counter.Add(1)) }
	}
	if wifi != nil {
		// Wi-Fi replaces the home route for this entire session. Revocation
		// must leave only the ordinary filtered proxies in every snapshot.
		list.peers = list.peers[1:]
		list.home = nil
	}
	pool := peerPool{slots: make([]Peer, len(list.peers)), ready: ready, wifi: wifi}
	if homeReady != nil {
		homeReady(false)
		if list.home != nil {
			pool.homeReady = homeReady
		}
	}
	if ready != nil {
		ready(0)
	}
	var workers sync.WaitGroup
	checksDone := make(chan struct{})
	workers.Go(func() {
		defer close(checksDone)
		runServerChecks(ctx, &pool, list.home != nil)
	})
	if wifi != nil {
		workers.Go(wifi.watch)
	}
	workers.Go(func() {
		err := pump(ctx, front.Device)
		if err == nil {
			err = errors.New("packet pump stopped")
		}
		cancel(err)
	})
	// Keep clients alive until all proxy workers have stopped dialing them.
	drained := make(chan struct{})
	for i, peer := range list.peers {
		workers.Go(func() {
			// Slot zero is reserved for the optional authenticated home path.
			slot := i + 1
			if list.home != nil {
				slot--
			}
			diag := diagnostics(ctx)
			phase := func(state string) {
				if diag == nil || ctx.Err() != nil {
					return
				}
				if slot > 0 {
					diag.record(func(s *DiagnosticSnapshot) { s.Peers[slot-1] = state })
				}
				if diag.Timeline != nil {
					diag.Timeline.add(serverLabel(int64(slot)) + " " + state)
				}
			}
			client := connect(ctx, id, peer, phase)
			if client == nil {
				return
			}
			phase("authenticated")
			defer client.Close()
			var candidate Peer = client
			if diag != nil && slot > 0 {
				candidate = slotPeer{Peer: client, slot: int64(slot)}
			}
			available := func(online bool) {
				if online {
					pool.set(i, candidate)
					phase("ready")
				} else {
					pool.set(i, nil)
					phase("recovering")
				}
			}
			if i == 0 && list.home != nil {
				gate := &homeGate{ctx: ctx, target: *list.home, client: client, direct: direct, publish: func(p Peer) { pool.set(i, p) }}
				available = func(online bool) {
					gate.setOnline(online)
					if online {
						phase("transport ready")
					} else {
						phase("recovering")
					}
				}
				// Do not destroy the client while the monitor is probing it.
				stopped := make(chan struct{})
				workers.Go(func() {
					defer close(stopped)
					gate.watch()
				})
				defer func() { <-stopped }()
			}
			available(true)
			transport.MaintainWithEvents(ctx, client, transport.Maintenance{
				IsDirect: client.IsDirect, RecheckDirect: client.RecheckDirect,
				Recovering: func(recovering bool) { available(!recovering) },
			})
			available(false)
			<-drained
		})
	}
	cancel(front.servePool(ctx, &pool))
	// A manual check can also hold a lease on a live client. Retire it
	// before allowing client.Close to tear down that network stack.
	<-checksDone
	close(drained)
	// Wake any packet reader still waiting on an empty queue. Keep the link
	// attached until the pump has finished its bounded write to the VPN.
	front.Device.BeginDrain()
	workers.Wait()
	front.Device.Close()
	return context.Cause(ctx)
}

// Startup failures get a fresh client. Once authenticated, the shared
// maintenance loop probes, renews and recovers that client's existing lease.
func connect(ctx context.Context, id *software.Identity, peer config.Peer, phase func(string)) *tailcat.Client {
	for delay := time.Second; ctx.Err() == nil; delay = min(delay*2, 128*time.Second) {
		phase("starting")
		c, err := transport.Client(id, software.NewKEM, peer.PublicKey, peer.Endpoint)
		if err != nil {
			phase("setup failed")
			return nil // invalid immutable descriptor
		}
		c.Logf = func(string, ...any) {}
		attempt, cancel := context.WithTimeout(ctx, 35*time.Second)
		step := "ping"
		phase(step)
		err = transport.Connect(attempt, c, peer.Relay)
		if err == nil {
			step = "data probe"
			phase(step)
			err = c.Probe(attempt)
		}
		if errors.Is(attempt.Err(), context.DeadlineExceeded) {
			phase(step + " timeout")
		} else if err != nil {
			phase(step + " failed")
		}
		cancel()
		if err == nil && ctx.Err() == nil {
			return c
		}
		c.Close()
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
	return nil
}

type peerPool struct {
	mu        sync.Mutex
	slots     []Peer        // Fixed policy order regardless of handshake completion order.
	available chan struct{} // Closed on publication. Waiters recheck under mu.
	wifi      *wifiPath
	ready     func(int)
	homeReady func(bool) // Non-nil only if the first slot is reserved for home.
}

func (p *peerPool) set(index int, peer Peer) {
	p.mu.Lock()
	defer p.mu.Unlock()
	changed := (p.slots[index] == nil) != (peer == nil)
	p.slots[index] = peer
	if peer != nil && p.available != nil {
		close(p.available)
		p.available = nil
	}
	if changed && index == 0 && p.homeReady != nil {
		p.homeReady(peer != nil)
	}
	if changed && p.ready != nil {
		n := 0
		for _, slot := range p.slots {
			if slot != nil {
				n++
			}
		}
		p.ready(n)
	}
}

// Track attempts by policy position. Peer implementations need not be
// comparable, and a recovered peer may replace the object in its slot.
type peerAttempts struct {
	wifi  bool
	slots [maxServers]bool
}

// Recheck current eligibility after each failed dial. Each configured
// server gets at most one attempt, including servers published mid-dial.
// Only the initial lookup can subscribe for a route, under the same lock
// as publication so no waiter misses the first ready peer.
func (p *peerPool) next(tried *peerAttempts) (Peer, <-chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !tried.wifi && p.wifi != nil && p.wifi.ctx.Err() == nil {
		tried.wifi = true
		return p.wifi, nil
	}
	for i, slot := range p.slots {
		if slot != nil && !tried.slots[i] {
			tried.slots[i] = true
			return slot, nil
		}
	}
	if *tried != (peerAttempts{}) {
		return nil, nil
	}
	if p.available == nil {
		p.available = make(chan struct{})
	}
	return nil, p.available
}

const routeWait = 5 * time.Second

// A peer can disappear again before a waiter runs, so a wake-up only
// triggers another lookup, never a new timeout.
func (p *peerPool) waitCandidate(ctx context.Context, trace streamTrace, tried *peerAttempts) Peer {
	peer, available := p.next(tried)
	if peer != nil || ctx.Err() != nil {
		return peer
	}
	d := diagnostics(ctx)
	d.record(func(s *DiagnosticSnapshot) { s.Waited++ })
	trace.event("Waiting for an eligible route")
	wait, cancel := context.WithTimeout(ctx, routeWait)
	defer cancel()
	for {
		select {
		case <-wait.Done():
		case <-available:
			peer, available = p.next(tried)
		}
		switch {
		case ctx.Err() != nil:
			trace.event("Route wait canceled")
			return nil
		case wait.Err() != nil:
			d.record(func(s *DiagnosticSnapshot) { s.NoPeer++ })
			trace.event("Route wait timed out")
			return nil
		case peer != nil:
			d.record(func(s *DiagnosticSnapshot) { s.Resumed++ })
			trace.event("Eligible route ready")
			return peer
		}
	}
}
