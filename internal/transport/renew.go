package transport

import (
	"context"
	"time"
)

const maxDirectRetryDelay = 128 * time.Second

type maintenanceClient interface {
	Renew(context.Context) error
	Probe(context.Context) error
	RefreshNetwork() error
	IsDirect() bool
	RecheckDirect() bool
}

// Maintain keeps an authenticated CLI session alive and looks for a direct
// path while relayed. Recovery preserves existing application sockets.
func Maintain(ctx context.Context, c maintenanceClient, report func(error)) {
	MaintainWithEvents(ctx, c, Maintenance{
		IsDirect:      c.IsDirect,
		RecheckDirect: c.RecheckDirect,
		Failed:        report,
	})
}

// Maintenance serializes network changes, optional on-demand renewals and
// scheduled lease refreshes on one worker. Closing an event channel disables
// that input. Cancel the context to stop the worker. Callbacks must not block.
type Maintenance struct {
	PathChanged <-chan struct{}
	RenewNow    <-chan struct{}
	Recovering  func(bool)
	// Set both for an initially verified connection. IsDirect only reads
	// the route. RecheckDirect tries discovery if still relayed and
	// returns true when another attempt is useful.
	IsDirect      func() bool
	RecheckDirect func() bool
	Renewed       func(time.Time)
	Failed        func(error)
}

func MaintainWithEvents(ctx context.Context, c maintenanceClient, events Maintenance) {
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
		delay = min(2*delay, maxDirectRetryDelay)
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
		}
	}
	verified := func() {
		setRecovering(false)
		if ctx.Err() != nil || events.RecheckDirect == nil {
			return
		}
		// The route can change in either direction without an OS event.
		// Only an observed direct path cancels a pending relay retry.
		if events.IsDirect != nil && events.IsDirect() {
			stopDirect()
		} else if retryDirect == nil {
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
	verified()
	for {
		var pathChanged, requested bool
		select {
		case <-ctx.Done():
			return
		case <-retryDirect:
			recheck()
			continue
		case _, ok := <-events.PathChanged:
			if !ok {
				events.PathChanged = nil
				continue
			}
			pathChanged = true
		case _, ok := <-events.RenewNow:
			if !ok {
				events.RenewNow = nil
				continue
			}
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
					verified()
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
			} else {
				verified()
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
		pathStillWorks := false
		if err == nil {
			err = renew(ctx)
			// A missed renewal need not mean the encrypted route is broken.
			// Keep a healthy path for the retry instead of rebinding it away.
			// This probe never counts as a lease refresh.
			if err != nil && ctx.Err() == nil && probe != nil {
				pathStillWorks = check() == nil
			}
		}
		// A successful renewal alone does not prove data can flow.
		// Mobile clients only publish a renewal after checking the data path.
		if err == nil && (recovering || events.Renewed != nil || events.RecheckDirect != nil) {
			err = check()
		}
		if ctx.Err() != nil {
			return
		}
		last = now().Round(0)
		if err != nil {
			setRecovering(!pathStillWorks)
			if events.Failed != nil {
				events.Failed(err)
			}
			nextRenew = last.Add(retry)
		} else {
			verified()
			if events.Renewed != nil {
				events.Renewed(last)
			}
			nextRenew = last.Add(interval)
			nextProbe = last.Add(30 * time.Second)
		}
	}
}
