package main

import (
	"encoding/json"
	"fmt"
	"time"
)

// The status command reads raw Tailscale status from the local control sockets,
// including sockets owned by daemons started before this CLI was installed.
type sessionStatus struct {
	Self *struct {
		Addrs []string
		Relay string `json:",omitempty"`
	}
	Peer map[string]*peerStatus
}

type peerStatus struct {
	PublicKey     string
	Path          string
	CurAddr       string `json:",omitempty"`
	Relay         string `json:",omitempty"`
	PeerRelay     string `json:",omitempty"`
	Active        bool
	RxBytes       int64
	TxBytes       int64
	LastWrite     time.Time `json:",omitzero"`
	LastHandshake time.Time `json:",omitzero"`
	InMagicSock   bool
	InEngine      bool
}

func (p *peerStatus) transportPath() string {
	switch {
	case p.CurAddr != "":
		return "direct"
	case p.PeerRelay != "":
		return "peer-relay"
	case p.InMagicSock && p.Active && p.Relay != "":
		// Magicsock selects DERP here and may also try a direct UDP candidate.
		return "derp"
	default:
		return "unknown"
	}
}

func summarizeStatus(responses map[string]json.RawMessage) (map[string]*sessionStatus, error) {
	sessions := make(map[string]*sessionStatus, len(responses))
	for name, raw := range responses {
		var session *sessionStatus
		if err := json.Unmarshal(raw, &session); err != nil {
			return nil, fmt.Errorf("%s: invalid session status: %w", name, err)
		}
		if session != nil {
			for _, peer := range session.Peer {
				if peer != nil {
					peer.Path = peer.transportPath()
				}
			}
		}
		sessions[name] = session
	}
	return sessions, nil
}
