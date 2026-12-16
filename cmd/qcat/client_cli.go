package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/ekarulf/quantumcat/internal/proxy"
)

type clientOptions struct {
	peer             string
	verbose          bool
	listen           string
	target           string
	port             uint16 // Published tunnel port for connect or UDP forwarding.
	udp              bool
	udpIdle          time.Duration
	json             bool
	exitOnStdinClose bool
}

func parseClientArgs(command string, args []string) (clientOptions, error) {
	var opts clientOptions
	f := flags(command)
	f.BoolVar(&opts.verbose, "verbose", false, "log transport and NAT traversal diagnostics to stderr")
	switch command {
	case "forward":
		f.BoolVar(&opts.json, "json", false, "write the bound network and address as one JSON line on stdout when ready")
		f.BoolVar(&opts.exitOnStdinClose, "exit-on-stdin-close", false, "stop forwarding when the supervising process closes stdin")
		f.BoolVar(&opts.udp, "udp", false, "forward UDP using LOCALPORT:TUNNELPORT")
		f.DurationVar(&opts.udpIdle, "udp-idle-timeout", proxy.DefaultUDPIdleTimeout, "close inactive UDP flows after this duration (requires --udp)")
	case "socks":
		f.StringVar(&opts.listen, "listen", "127.0.0.1:1080", "local SOCKS listen address")
	case "connect":
	default:
		return opts, fmt.Errorf("unknown client command %q", command)
	}
	if err := f.Parse(args); err != nil {
		return opts, err
	}
	opts.peer = f.Arg(0)
	switch command {
	case "connect":
		if f.NArg() != 2 {
			return opts, errors.New("connect requires PEER PORT")
		}
		port, err := strconv.ParseUint(f.Arg(1), 10, 16)
		if err != nil || port < 2 {
			return opts, errors.New("connect port must be 2–65535")
		}
		opts.port = uint16(port)
	case "socks":
		if f.NArg() != 1 {
			return opts, errors.New("socks requires PEER")
		}
		host, port, err := net.SplitHostPort(opts.listen)
		if err != nil {
			return opts, err
		}
		if !net.ParseIP(host).IsLoopback() {
			return opts, errors.New("local listener must use a loopback IP")
		}
		if _, err := net.LookupPort("tcp", port); err != nil {
			return opts, err
		}
	case "forward":
		if opts.udp {
			if f.NArg() != 2 {
				return opts, errors.New("UDP forward requires PEER LOCALPORT:TUNNELPORT")
			}
			if opts.udpIdle <= 0 {
				return opts, errors.New("UDP idle timeout must be positive")
			}
			var err error
			opts.listen, opts.port, err = udpForwardSpec(f.Arg(1))
			return opts, err
		}
		var idleFlagSet bool
		f.Visit(func(fl *flag.Flag) {
			if fl.Name == "udp-idle-timeout" {
				idleFlagSet = true
			}
		})
		if idleFlagSet {
			return opts, errors.New("--udp-idle-timeout requires --udp")
		}
		if f.NArg() != 2 {
			return opts, errors.New("forward requires PEER LOCALPORT:HOST:PORT")
		}
		localPort, target, ok := strings.Cut(f.Arg(1), ":")
		if !ok {
			return opts, errors.New("forward requires LOCALPORT:HOST:PORT")
		}
		if err := proxy.ValidateTarget(target); err != nil {
			return opts, err
		}
		port, err := strconv.ParseUint(localPort, 10, 16)
		if err != nil {
			return opts, fmt.Errorf("invalid local TCP port %q", localPort)
		}
		opts.listen = net.JoinHostPort("127.0.0.1", strconv.FormatUint(port, 10))
		opts.target = target
	}
	return opts, nil
}

// Report the address assigned by the OS, including when the requested port was zero.
func (opts clientOptions) reportListener(stdout, stderr io.Writer, addr net.Addr) error {
	if opts.json {
		return json.NewEncoder(stdout).Encode(struct {
			Network string `json:"network"`
			Address string `json:"address"`
		}{addr.Network(), addr.String()})
	}
	if opts.udp {
		fmt.Fprintf(stderr, "Listening on UDP %s -> tunnel port %d\n", addr, opts.port)
	} else {
		fmt.Fprintln(stderr, "Listening on", addr)
	}
	return nil
}
