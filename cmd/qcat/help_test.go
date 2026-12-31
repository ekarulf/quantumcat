package main

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestCommandHelp(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		args, contains, excludes string
	}{
		{"--help", "QuantumCat ", "Usage of qcat"},
		{"connect --help", "PEER PORT", "-listen"},
		{"help connect", "-verbose", "-udp"},
		{"help serve", "-max-sessions-per-identity int", "unexpected arguments"},
		{"serve --help", "-qr", "unexpected arguments"},
		{"qr --help", "https://discover.qcat.dev", "unexpected arguments"},
		{"help pair", "two-minute invitation", "unexpected arguments"},
		{"join --help", "one-use link", "unexpected arguments"},
		{"status -h", "status", "takes no arguments"},
		{"identity init --help", "-provider", "peer add"},
		{"help peer", "peer remove NAME", "identity init"},
		{"help peer add", "peer add NAME FILE.qpeer", "peer list"},
		{"peer add -h", "peer add NAME HTTPS_URL", "peer list"},
		{"down --help", "[PEER|RUNTIME]", "stopping"},
		{"debug --help", "debug", "Secure Enclave helper"},
	} {
		t.Run(tc.args, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], append([]string{"--config", dir}, strings.Fields(tc.args)...)...)
			cmd.Env = append(os.Environ(), "QCAT_TEST_CLI=1")
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err != nil || stderr.Len() != 0 || !bytes.Contains(out, []byte(tc.contains)) || bytes.Contains(out, []byte(tc.excludes)) {
				t.Fatalf("exit: %v\nstdout: %s\nstderr: %s", err, out, stderr.Bytes())
			}
		})
	}
}
