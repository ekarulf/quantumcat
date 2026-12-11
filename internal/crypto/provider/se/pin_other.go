//go:build !darwin

package se

func pinHelper() (func() (*Helper, error), func(), error) {
	return Open, func() {}, nil
}
