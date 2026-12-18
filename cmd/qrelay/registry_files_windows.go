package main

import (
	"os"

	"github.com/ekarulf/quantumcat/internal/trust"
)

func checkPrivate(f *os.File, _ os.FileInfo) error {
	return trust.File(f, true)
}
