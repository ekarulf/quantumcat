package mobile

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/ekarulf/quantumcat/internal/crypto/provider"
	"github.com/ekarulf/quantumcat/internal/discovery"
)

// JoinPairing accepts only invitations on the built-in discovery domain.
// Keep the invitation and verification code out of persistent app state.
func JoinPairing(ctx context.Context, link string, ident provider.Identity, name string, show func(string), confirm <-chan struct{}) (Peer, error) {
	if show == nil || confirm == nil {
		return Peer{}, errors.New("pairing needs an interactive code comparison")
	}
	p, err := discovery.JoinPairing(ctx, discovery.DefaultOrigin, link, ident, name, func(prompt context.Context, code string) (bool, error) {
		show(code)
		select {
		case _, ok := <-confirm:
			return ok, prompt.Err()
		case <-prompt.Done():
			return false, prompt.Err()
		}
	})
	if err != nil {
		return Peer{}, err
	}
	data, err := json.Marshal(p)
	if err != nil {
		return Peer{}, err
	}
	return ParseServer(data)
}
