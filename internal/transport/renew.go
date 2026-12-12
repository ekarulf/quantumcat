package transport

import (
	"context"
	"time"

	"github.com/tailscale/tailcat"
)

// Maintain refreshes the authenticated lease without closing application flows.
// Failed attempts leave traffic state intact and retry while the caller lives.
func Maintain(ctx context.Context, c *tailcat.Client, report func(error)) {
	MaintainWithEvents(ctx, c, Maintenance{Failed: report})
}

// Maintenance serializes network changes, optional on-demand renewals and
// scheduled lease refreshes on one worker. Callbacks must not block.
type Maintenance struct {
	PathChanged <-chan struct{}
	RenewNow    <-chan struct{}
	Recovering  func(bool)
	// Set only for an initially verified connection. Return true while
	// the peer is still relayed and another attempt is useful.
	RecheckDirect func() bool
	Renewed       func(time.Time)
	Failed        func(error)
}

func MaintainWithEvents(ctx context.Context, c *tailcat.Client, events Maintenance) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	watch(ctx, c.Renew, c.Probe, c.RefreshNetwork, RenewInterval, 5*time.Second, ticker.C, time.Now, events)
}

func maintain(ctx context.Context, renew func(context.Context) error, interval, retry time.Duration, report func(error)) {
	step := min(interval, retry, 5*time.Second)
	ticker := time.NewTicker(step)
	defer ticker.Stop()
	watch(ctx, renew, nil, nil, interval, retry, ticker.C, time.Now, Maintenance{Failed: report})
}

// Use wall time: macOS's monotonic clock can stop during sleep. Read the clock
// after receiving a tick rather than trusting a stale buffered ticker value.
func watch(ctx context.Context, renew, probe func(context.Context) error, refresh func() error,
	interval, retry time.Duration, ticks <-chan time.Time, now func() time.Time, events Maintenance) {
	last := now().Round(0)
	nextRenew, nextProbe := last.Add(interval), last.Add(30*time.Second)
	recovering := false
	// The first retries are faster than the 5s maintenance tick. Run the
	// timer on this worker so discovery cannot race a rebind or renewal.
	var directTimer *time.Timer
	var retryDirect <-chan time.Time
	delay := time.Second
	stopDirect := func() {
		if directTimer != nil {
			directTimer.Stop()
		}
		retryDirect = nil
		delay = time.Second
	}
	defer stopDirect()
	recheck := func() {
		if ctx.Err() != nil || events.RecheckDirect == nil || !events.RecheckDirect() {
			stopDirect()
			return
		}
		if directTimer == nil {
			directTimer = time.NewTimer(delay)
		} else {
			directTimer.Reset(delay)
		}
		retryDirect = directTimer.C
		delay = min(2*delay, 512*time.Second)
	}
	setRecovering := func(value bool) {
		if recovering == value {
			return
		}
		recovering = value
		if events.Recovering != nil {
			events.Recovering(value)
		}
		if value {
			stopDirect()
		} else {
			recheck()
		}
	}
	check := func() error {
		if probe == nil {
			return nil
		}
		probeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		return probe(probeCtx)
	}
	// A verified session can start on a relay even without a handoff.
	recheck()
	for {
		var pathChanged, requested bool
		select {
		case <-ctx.Done():
			return
		case <-retryDirect:
			recheck()
			continue
		case <-events.PathChanged:
			pathChanged = true
		case <-events.RenewNow:
			requested = true
		case <-ticks:
		}
		current := now().Round(0)
		gap := current.Sub(last)
		last = current
		if gap > 15*time.Second || gap < 0 {
			setRecovering(true)
			nextRenew = current
		}
		if requested || (pathChanged && recovering) {
			nextRenew = current
		}

		// A path change usually needs only a rebind and encrypted probe.
		// It must not extend the lease or replace live application sockets.
		var err error
		rebound := false
		if pathChanged && !recovering {
			setRecovering(true)
			if refresh != nil {
				err = refresh()
				rebound = true
			}
			if err == nil {
				err = check()
				if err == nil {
					setRecovering(false)
					nextProbe = now().Round(0).Add(30 * time.Second)
				} else {
					// Keep the failed health status through reauthentication.
					nextRenew = current
					err = nil
				}
			}
		} else if !recovering && !current.Before(nextProbe) {
			if check() != nil {
				setRecovering(true)
				nextRenew = current
			} else if retryDirect == nil && events.RecheckDirect != nil {
				// Direct can fall back to DERP without another OS event.
				// Inspect the route after a successful health check. This
				// sends nothing if still direct and preserves any backoff.
				recheck()
			}
			nextProbe = now().Round(0).Add(30 * time.Second)
		}
		if ctx.Err() != nil {
			return
		}
		if err == nil && current.Before(nextRenew) {
			last = now().Round(0)
			continue
		}
		if err == nil && recovering && !rebound && refresh != nil {
			err = refresh()
		}
		if err == nil {
			err = renew(ctx)
		}
		// A successful relay handshake alone does not prove data can flow.
		// Mobile clients only publish a renewal after checking the data path.
		if err == nil && (recovering || events.Renewed != nil) {
			err = check()
		}
		if ctx.Err() != nil {
			return
		}
		last = now().Round(0)
		if err != nil {
			setRecovering(true)
			if events.Failed != nil {
				events.Failed(err)
			}
			nextRenew = last.Add(retry)
		} else {
			setRecovering(false)
			if events.Renewed != nil {
				events.Renewed(last)
			}
			nextRenew = last.Add(interval)
			nextProbe = last.Add(30 * time.Second)
		}
	}
}
