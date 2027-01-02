package transport

import (
	"context"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/discovery"
	"github.com/tailscale/tailcat"
	"tailscale.com/tailcfg"
)

// Connect starts a new client. The map may change the relays used by this
// connection, never the saved pin or the keys captured by Client's bootstrap.
func Connect(ctx context.Context, c *tailcat.Client, ref *config.RelayMap) error {
	return connect(ctx, c, ref, discovery.ResolveRelays)
}

func connect(ctx context.Context, c *tailcat.Client, ref *config.RelayMap,
	resolve func(context.Context, config.RelayMap) (*tailcfg.DERPRegion, error)) error {
	if ref != nil {
		ci, err := tailcat.ParseAddr(c.Server)
		if err != nil {
			return err
		}
		region, err := resolve(ctx, *ref)
		if err == nil && region != nil && region.RegionID.Int64() == ref.Region {
			ci.Region = []*tailcfg.DERPRegion{region}
			c.Server = ci.Addr()
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := c.Ping(ctx)
	return err
}
