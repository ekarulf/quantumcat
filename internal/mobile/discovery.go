package mobile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/discovery"
	"github.com/tailscale/tailcat"
)

// DiscoverServer resolves one canonical ID at the built-in discovery service.
// Pass nil to review a new pairing or a saved descriptor to share an existing
// server. Only the ID goes into the request. The pin stays on the device.
func DiscoverServer(ctx context.Context, id string, saved []byte) (Peer, error) {
	return discoverServer(ctx, id, saved, discovery.Fetch)
}

func discoverServer(ctx context.Context, id string, saved []byte, fetch func(context.Context, string) (config.Peer, error)) (Peer, error) {
	var empty Peer
	url, err := discovery.URL(discovery.DefaultOrigin, id)
	if err != nil {
		return empty, errors.New("Invalid pairing link.")
	}
	var pin config.Peer
	if saved != nil {
		pin, _, err = parse(saved)
		if err != nil || pin.PeerID != id {
			return empty, errors.New("Invalid saved pairing.")
		}
	}
	peer, err := fetch(ctx, url)
	if err != nil {
		return empty, errors.New("Couldn’t verify a current registration. Check the link and whether the server is running with --discover.")
	}
	if peer.PeerID != id || peer.Validate() != nil || peer.Endpoint == "" {
		return empty, errors.New("The registration doesn’t match this server.")
	}
	if saved != nil {
		// Relay selection and display names may change without changing a pin.
		a, errA := tailcat.ParseAddr(pin.Endpoint)
		b, errB := tailcat.ParseAddr(peer.Endpoint)
		if errA != nil || errB != nil || !bytes.Equal(pin.PublicKey, peer.PublicKey) ||
			a.ServerPublic != b.ServerPublic || a.ServerDiscoPublic != b.ServerDiscoPublic {
			return empty, errors.New("The registered keys differ from this pairing. Verify them with the server operator before sharing.")
		}
	}
	data, err := json.Marshal(peer)
	if err != nil {
		return empty, err
	}
	return ParseServer(data)
}
