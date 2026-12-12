//go:build darwin && !ios && qcat_bridge_test && cgo

package mobile

import "context"

func init() { allowLoopbackTestRelay = true }

// RenewForBridgeTest exercises the same Swift-backed bootstrap a second time
// without making the host integration test wait for the renewal timer.
func (s *Session) RenewForBridgeTest(ctx context.Context) error {
	if err := s.client.Renew(ctx); err != nil {
		return err
	}
	return s.client.Probe(ctx)
}
