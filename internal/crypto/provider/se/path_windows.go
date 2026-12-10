package se

import "errors"

func helperPath() (string, error) {
	return "", errors.New("Secure Enclave requires Apple Silicon and macOS 26 or later; use the software provider on Windows")
}
