package mobile

import (
	"time"

	"github.com/ekarulf/quantumcat/internal/status"
	"tailscale.com/ipn/ipnstate"
)

// SessionStatus keeps the app's availability label separate from the send
// path. An idle tunnel can still have a selected route.
type SessionStatus struct {
	State     string           `json:"state"`
	Transport *TransportStatus `json:"transport,omitempty"`
}

// TransportStatus exposes only the qcat status fields for this session.
// Timestamps are Unix seconds. Addresses and the node public key are for
// the local app, and should stay out of diagnostics exported off-device.
type TransportStatus struct {
	Path           string   `json:"path"`
	PublicKey      string   `json:"publicKey"`
	CurrentAddress string   `json:"currentAddress,omitempty"`
	Relay          string   `json:"relay,omitempty"`
	PeerRelay      string   `json:"peerRelay,omitempty"`
	Active         bool     `json:"active"`
	RxBytes        int64    `json:"rxBytes"`
	TxBytes        int64    `json:"txBytes"`
	LastWrite      float64  `json:"lastWrite,omitempty"`
	LastHandshake  float64  `json:"lastHandshake,omitempty"`
	InMagicSock    bool     `json:"inMagicSock"`
	InEngine       bool     `json:"inEngine"`
	LocalAddresses []string `json:"localAddresses,omitempty"`
	LocalRelay     string   `json:"localRelay,omitempty"`
}

func (s *Session) Status() string { return s.Snapshot().State }

// Snapshot reads the engine once, without a probe or an extra handshake.
func (s *Session) Snapshot() SessionStatus {
	if s.ctx.Err() != nil {
		return SessionStatus{State: "Disconnected"}
	}
	if s.recovering.Load() {
		return SessionStatus{State: "Recovering"}
	}
	return sessionStatus(s.client.Status())
}

func sessionStatus(st *ipnstate.Status) SessionStatus {
	report := SessionStatus{State: "Connecting"}
	// Each packet session has one paired server. Never attribute an
	// ambiguous snapshot to a server by map iteration order.
	if st == nil || len(st.Peer) != 1 {
		return report
	}
	for node, p := range st.Peer {
		if p == nil {
			return report
		}
		path := status.Path(p.CurAddr, p.PeerRelay, p.Relay, p.InMagicSock, p.LastWrite)
		report.Transport = &TransportStatus{
			Path: path, PublicKey: node.String(), CurrentAddress: p.CurAddr,
			Relay: p.Relay, PeerRelay: p.PeerRelay, Active: p.Active,
			RxBytes: p.RxBytes, TxBytes: p.TxBytes,
			LastWrite: unixSeconds(p.LastWrite), LastHandshake: unixSeconds(p.LastHandshake),
			InMagicSock: p.InMagicSock, InEngine: p.InEngine,
		}
		if st.Self != nil {
			report.Transport.LocalAddresses = st.Self.Addrs
			report.Transport.LocalRelay = st.Self.Relay
		}
		switch {
		case p.InMagicSock && !p.LastWrite.IsZero() && !p.Active:
			report.State = "Idle"
		case path == "direct":
			report.State = "Direct"
		case path == "peer-relay":
			report.State = "Peer relay"
		case path == "derp":
			report.State = "DERP relay"
		}
	}
	return report
}

func unixSeconds(t time.Time) float64 {
	if t.IsZero() {
		return 0
	}
	return float64(t.Unix()) + float64(t.Nanosecond())/float64(time.Second)
}
