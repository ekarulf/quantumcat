package se

import (
	"context"
	"errors"
	"time"
)

// AppIdentity uses the app's Keychain reference. The CLI never has the
// reference and cannot pass in a different one. Only this helper implements
// the extra read-only server operations.
type AppIdentity struct{ *Identity }

// An empty name requests the JSON name index. A named lookup returns
// exactly one .qpeer. Read through the same helper as the signing key so
// removing access also invalidates the client's periodic pin check.
func (a *AppIdentity) ServerData(ctx context.Context, name string) ([]byte, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	// Time spent waiting for a handshake is separate from the lookup budget.
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	op := byte(10)
	if name != "" {
		op = 11
	}
	// A read is safe to replay once if the helper dies during the request.
	// Keep the same deadline and never retry an explicit refusal.
	for attempt := 0; ; attempt++ {
		if err := a.ensureHelper(ctx); err != nil {
			return nil, err
		}
		data, err := a.helper.callLimited(ctx, op, []byte(name), 128*1024+1)
		if ctxErr := ctx.Err(); ctxErr != nil {
			err = ctxErr
		}
		if err == nil {
			return data, nil
		}
		a.discardHelper()
		if attempt > 0 || !errors.Is(err, errHelperIPC) {
			return nil, err
		}
	}
}
