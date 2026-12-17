// Command mosh-qcat connects mosh-client to a loopback mosh-server through
// the public qcat CLI. It never needs access to QuantumCat's private keys.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "mosh-qcat:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("mosh-qcat", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.Usage = func() {
		fmt.Println("mosh-qcat [OPTIONS] PEER [-- COMMAND...]")
		fmt.Println("Start mosh-server over SSH and forward its UDP port through qcat.")
		f.SetOutput(os.Stdout)
		f.PrintDefaults()
	}
	// Never pass an inherited Mosh key to SSH or qcat.
	env := moshEnvironment(os.Environ(), "")
	f.Func("config", "qcat configuration directory (also used by the SSH ProxyCommand)", func(dir string) error {
		if dir == "" {
			return errors.New("missing directory")
		}
		// An explicit directory selects the standalone identity for both
		// the SSH proxy and UDP forward, even in a shared Mac CLI shell.
		env = append(env, "QCAT_CONFIG_DIR="+dir, "QCAT_USE_APP=0")
		return nil
	})
	verbose := f.Bool("verbose", false, "log transport and NAT traversal diagnostics to stderr")
	host := f.String("ssh-host", "", "SSH destination/alias (defaults to peer name)")
	serverPort := f.Int("server-port", 0, "fixed remote port (default chosen by mosh-server)")
	tunnelPort := f.Int("tunnel-port", 0, "published tunnel port (defaults to the port reported by mosh-server)")
	localPort := f.Int("local-port", 0, "local loopback UDP port (zero selects a free port)")
	server := f.String("mosh-server", "", "remote executable path (default uses PATH or Homebrew)")
	if err := f.Parse(args); err != nil {
		return err
	}
	args = f.Args()
	if len(args) == 0 {
		return errors.New("a qcat peer name is required")
	}
	peerName, command := args[0], args[1:]
	if len(command) > 0 && command[0] == "--" {
		command = command[1:]
	}
	if *host == "" {
		*host = peerName
	}
	if strings.HasPrefix(*host, "-") || strings.ContainsAny(*host, "\x00\r\n") || strings.ContainsRune(*server, 0) {
		return errors.New("invalid SSH destination or mosh-server path")
	}
	if *serverPort < 0 || *serverPort > 65535 || *tunnelPort < 0 || *tunnelPort > 65535 || *localPort < 0 || *localPort > 65535 {
		return errors.New("ports must be 1–65535, or zero for automatic selection")
	}
	qcat, err := exec.LookPath("qcat")
	if err != nil {
		return err
	}
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		return err
	}
	moshClient, err := exec.LookPath("mosh-client")
	if err != nil {
		return err
	}
	// Let qcat check the alias and public descriptor before starting a
	// remote process. The actual forward authenticates and watches the peer.
	show := exec.CommandContext(ctx, qcat, "peer", "show", "--", peerName)
	show.Env, show.Stderr = env, os.Stderr
	output, err := show.Output()
	if err != nil {
		return fmt.Errorf("qcat peer show: %w", err)
	}
	var peer struct{ Endpoint string }
	if err := json.Unmarshal(output, &peer); err != nil {
		return fmt.Errorf("invalid qcat peer descriptor: %w", err)
	}
	if peer.Endpoint == "" {
		return errors.New("peer has no endpoint, pair its qcat serve --export descriptor")
	}

	session, err := bootstrapMosh(ctx, env, ssh, *host, *server, *serverPort, command)
	if err != nil {
		return err
	}
	if *tunnelPort == 0 {
		*tunnelPort = session.port
	}
	forwardArgs := []string{"forward", "--udp", "--json", "--exit-on-stdin-close"}
	if *verbose {
		forwardArgs = append(forwardArgs, "--verbose")
	}
	forwardArgs = append(forwardArgs, "--", peerName, fmt.Sprintf("%d:%d", *localPort, *tunnelPort))
	return withForward(ctx, qcat, env, forwardArgs, *localPort, func(ctx context.Context, port string) error {
		fmt.Fprintf(os.Stderr, "Mosh via %s: 127.0.0.1:%s -> tunnel %d -> server loopback:%d\n", peerName, port, *tunnelPort, session.port)
		return runClient(ctx, moshClient, port, session.key)
	})
}
