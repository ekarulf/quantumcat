// Package status interprets transport snapshots for the CLI and packet tunnels.
package status

import "time"

// Path reports the selected send path, independent of recent activity.
// A peer can have a home DERP region even on a direct connection.
func Path(currentAddress, peerRelay, relay string, inMagicSock bool, lastWrite time.Time) string {
	switch {
	case currentAddress != "":
		return "direct"
	case peerRelay != "":
		return "peer-relay"
	case inMagicSock && !lastWrite.IsZero() && relay != "":
		// Magicsock selects DERP here and may also try a direct UDP candidate.
		return "derp"
	default:
		return "unknown"
	}
}
