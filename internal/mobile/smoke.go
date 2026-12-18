//go:build darwin && !ios && qcat_bridge_test && cgo

package mobile

import (
	"context"
	"net"
)

func init() { allowLoopbackTestRelay = true }

// Exercise the installed callback even though the smoke fixture forces DERP.
func (s *Session) DialRenewalForBridgeTest(ctx context.Context) (net.Conn, error) {
	return s.client.DialRenewal(ctx)
}

// RenewForBridgeTest exercises the same Swift-backed bootstrap a second time
// without making the host integration test wait for the renewal timer.
func (s *Session) RenewForBridgeTest(ctx context.Context) error {
	if err := s.client.Renew(ctx); err != nil {
		return err
	}
	return s.client.Probe(ctx)
}
