package mobile

import (
	"context"
	"encoding/json"

	"github.com/ekarulf/quantumcat/internal/crypto/provider"
	"github.com/ekarulf/quantumcat/internal/discovery"
)

// JoinPairing accepts only invitations on the built-in discovery domain.
// Keep the invitation and verification code out of persistent app state.
func JoinPairing(ctx context.Context, link string, ident provider.Identity, name string, show func(string)) (Peer, error) {
	p, err := discovery.JoinPairing(ctx, discovery.DefaultOrigin, link, ident, name, show)
	if err != nil {
		return Peer{}, err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return Peer{}, err
	}
	return ParseServer(data)
}
