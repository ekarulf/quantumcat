package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/proxy"
)

func TestClientValidatesArgumentsBeforePeerLookup(t *testing.T) {
	s := config.Store{Dir: t.TempDir()}
	for _, tc := range []struct{ command, arguments, want string }{
		{"connect", "lab", "connect requires PEER PORT"},
		{"connect", "lab 1", "connect port"},
		{"connect", "lab 65536", "connect port"},
		{"connect", "--listen 127.0.0.1:0 lab 22", "flag provided but not defined"},
		{"connect", "--json lab 22", "flag provided but not defined"},
		{"socks", "--exit-on-stdin-close lab", "flag provided but not defined"},
		{"forward", "--listen 127.0.0.1:0 lab 0:localhost:22", "flag provided but not defined"},
		{"forward", "--udp-idle-timeout 2m lab 0:localhost:22", "requires --udp"},
		{"forward", "lab", "forward requires PEER LOCALPORT:HOST:PORT"},
		{"forward", "lab invalid:host:22", "invalid local TCP port"},
		{"forward", "lab 0:host:0", "invalid target"},
		{"forward", "--udp lab 53:0", "invalid tunnel UDP port"},
		{"forward", "--udp --udp-idle-timeout 0s lab 0:53", "timeout must be positive"},
		{"socks", "lab extra", "socks requires PEER"},
		{"socks", "--listen 0.0.0.0:1080 lab", "loopback"},
		{"socks", "--listen 127.0.0.1:65536 lab", "invalid port"},
		{"socks", "--udp lab", "flag provided but not defined"},
	} {
		t.Run(tc.command+" "+tc.arguments, func(t *testing.T) {
			err := client(t.Context(), s, tc.command, strings.Fields(tc.arguments))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestParseValidClientArgs(t *testing.T) {
	for _, tc := range []struct {
		command, arguments string
		want               clientOptions
	}{
		{"connect", "--verbose lab 22", clientOptions{peer: "lab", verbose: true, port: 22}},
		{"socks", "lab", clientOptions{peer: "lab", listen: "127.0.0.1:1080"}},
		{"socks", "-listen [::1]:0 lab", clientOptions{peer: "lab", listen: "[::1]:0"}},
		{"forward", "lab 0:[::1]:22", clientOptions{peer: "lab", target: "[::1]:22", listen: "127.0.0.1:0", udpIdle: proxy.DefaultUDPIdleTimeout}},
		{"forward", "--json --udp --exit-on-stdin-close lab 0:53", clientOptions{peer: "lab", listen: "127.0.0.1:0", port: 53, udp: true, udpIdle: proxy.DefaultUDPIdleTimeout, json: true, exitOnStdinClose: true}},
		{"forward", "-udp --udp-idle-timeout 3s lab 0:53", clientOptions{peer: "lab", listen: "127.0.0.1:0", port: 53, udp: true, udpIdle: 3 * time.Second}},
	} {
		t.Run(tc.command+" "+tc.arguments, func(t *testing.T) {
			opts, err := parseClientArgs(tc.command, strings.Fields(tc.arguments))
			if err != nil || opts != tc.want {
				t.Fatalf("options = %+v, error = %v; want %+v", opts, err, tc.want)
			}
		})
	}
}
