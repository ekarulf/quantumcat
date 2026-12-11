//go:build !darwin

package se

import "context"

func pinHelper() (helperOpener, func(), error) {
	return func(context.Context) (*Helper, error) { return Open() }, func() {}, nil
}
