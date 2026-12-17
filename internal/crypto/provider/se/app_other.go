//go:build !darwin || ios

package se

import (
	"context"
	"errors"
)

func AppDefault(context.Context) (bool, error) { return false, nil }

func OpenAppIdentity(context.Context, bool) (*AppIdentity, error) {
	return nil, errors.New("--app requires QuantumCat for macOS")
}
