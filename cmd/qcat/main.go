package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/control"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/se"
	"github.com/ekarulf/quantumcat/internal/discovery"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/proxy"
	"github.com/ekarulf/quantumcat/internal/transport"
	"github.com/ekarulf/quantumcat/internal/version"
	"github.com/tailscale/tailcat"
	_ "tailscale.com/feature/condregister/portmapper"
	"tailscale.com/tailcfg"
	"tailscale.com/types/logger"
	"tailscale.com/wgengine/filter"
)

func main() {
	// The relay transport honors SSLKEYLOGFILE by default. A debugging
	// setting inherited from the shell must not export TLS session keys.
	if os.Getenv("SSLKEYLOGFILE") != "" {
		if err := os.Unsetenv("SSLKEYLOGFILE"); err != nil {
			fmt.Fprintln(os.Stderr, "qcat: cannot disable TLS key logging:", err)
			os.Exit(1)
		}
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "qcat:", err)
		os.Exit(1)
	}
}

func emit(v any) error { e := json.NewEncoder(os.Stdout); e.SetIndent("", "  "); return e.Encode(v) }

func transportLogf(verbose bool) logger.Logf {
	if verbose {
		return log.New(os.Stderr, "qcat: ", log.LstdFlags).Printf
	}
	return logger.Discard
}

func run(ctx context.Context, args []string) error {
	f := flags("qcat")
	var source storeOptions
	f.BoolFunc("app", "use the macOS app identity and pairings", func(value string) error {
		use, err := strconv.ParseBool(value)
		source.app = &use
		return err
	})
	f.Func("config", "configuration directory", func(dir string) error {
		if dir == "" {
			return errors.New("missing directory")
		}
		source.dir = dir
		return nil
	})
	if err := f.Parse(args); err != nil {
		return err
	}
	if source.app != nil && *source.app && source.dir != "" {
		return errors.New("--app and --config cannot be used together")
	}
	args = f.Args()
	if len(args) == 0 {
		fmt.Print(usageFor(""))
		return nil
	}
	if args[0] == "help" {
		h := flags("help")
		if err := h.Parse(args[1:]); err != nil {
			return err
		}
		if h.NArg() == 0 {
			fmt.Print(usageFor(""))
			return nil
		}
		topic := strings.Join(h.Args(), " ")
		if usageFor(topic) == "" || topic == "" {
			return fmt.Errorf("unknown help topic %q", topic)
		}
		// Use the command's own flag set for both spellings of help.
		args = append(h.Args(), "--help")
	}
	name, args := args[0], args[1:]
	if (name == "peer" || name == "identity") && len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = name+" "+args[0], args[1:]
	}
	switch name {
	case "identity init":
		return initIdentity(ctx, source, args)
	case "serve":
		return serve(ctx, source, args)
	case "qr":
		return showQR(ctx, source, args)
	case "pair":
		return pair(ctx, source, args)
	case "join":
		return join(ctx, source, args)
	case "forward", "socks", "connect":
		return client(ctx, source, name, args)
	}

	// Commands with only positional arguments also support -h, --help and --.
	if name == "" || usageFor(name) == "" {
		return fmt.Errorf("unknown command %q; use qcat help", name)
	}
	f = flags(name)
	if err := f.Parse(args); err != nil {
		return err
	}
	args = f.Args()
	switch name {
	case "version":
		if len(args) != 0 {
			return errors.New("version takes no arguments")
		}
		fmt.Print(version.Current())
		return nil
	case "identity show", "peer list", "peer show":
		if name == "peer show" {
			if len(args) != 1 {
				return errors.New("peer show requires NAME")
			}
		} else if len(args) != 0 {
			return fmt.Errorf("%s takes no arguments", name)
		}
		s, err := source.open(ctx)
		if err != nil {
			return err
		}
		defer s.close()
		switch name {
		case "identity show":
			return showIdentity(ctx, s)
		case "peer show":
			p, err := s.Peer(args[0])
			if err != nil {
				return err
			}
			// File exports carry embedded nodes, not local refresh policy.
			p.Relay = nil
			return emit(p)
		}
		p, err := s.Peers()
		if err != nil {
			return err
		}
		for i := range p {
			p[i].Relay = nil
		}
		return emit(p)
	case "peer add", "peer remove":
		s, err := source.standalone(ctx, false)
		if err != nil {
			return err
		}
		return editPeers(ctx, s, name, args)
	case "status", "down":
		dir, app, err := source.selection(ctx, false)
		if err != nil {
			return err
		}
		runtimes := control.ForStore(dir, app)
		if name == "status" {
			if len(args) != 0 {
				return errors.New("status takes no arguments")
			}
			status, err := runtimes.Query("", "status")
			if err != nil {
				return err
			}
			sessions, err := summarizeStatus(status)
			if err != nil {
				return err
			}
			return emit(sessions)
		}
		if len(args) > 1 {
			return errors.New("down takes an optional peer or runtime name")
		}
		target := ""
		if len(args) == 1 {
			target = args[0]
		}
		result, err := runtimes.Query(target, "stop")
		if err != nil {
			return err
		}
		return emit(result)
	case "debug":
		if len(args) != 0 {
			return errors.New("debug takes no arguments")
		}
		if source.app != nil && *source.app {
			return errors.New("debug checks the standalone Secure Enclave helper. Use qcat --app identity show to check app access")
		}
		h, err := se.Open()
		if err != nil {
			return err
		}
		defer h.Close()
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		caps, err := h.Capabilities(ctx)
		if err != nil {
			return err
		}
		fmt.Println(string(caps))
		return nil
	default:
		return fmt.Errorf("choose a subcommand; see qcat %s --help", name)
	}
}

func initIdentity(ctx context.Context, source storeOptions, args []string) error {
	f := flags("identity init")
	name := f.String("name", "default", "device name")
	kind := f.String("provider", "", "key provider")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("identity init takes no positional arguments")
	}
	s, err := source.standalone(ctx, false)
	if err != nil {
		return err
	}
	if err := s.Init(ctx, *name, *kind); err != nil {
		return err
	}
	return showIdentity(ctx, s)
}

func showIdentity(ctx context.Context, s clientStore) error {
	i, _, meta, close, err := s.Identity(ctx)
	if err != nil {
		return err
	}
	defer close()
	pub, err := i.PublicKey(ctx)
	if err != nil {
		return err
	}
	return emit(config.Peer{Version: config.PeerVersion, Name: meta.Name, PeerID: protocol.ID(pub).String(), PublicKey: pub})
}

func editPeers(ctx context.Context, s config.Store, name string, args []string) error {
	switch {
	case name == "peer add" && len(args) == 2:
		if strings.Contains(args[1], "://") {
			if !strings.HasPrefix(args[1], "https://") {
				return errors.New("discovery links require HTTPS")
			}
			if strings.Contains(args[1], "#pair=") {
				return errors.New("private invitation: use qcat join NAME and paste the link at the prompt")
			}
			return s.AddPeer(args[0], func() (config.Peer, error) {
				return discovery.Fetch(ctx, args[1])
			})
		}
		return s.Add(args[0], args[1])
	case name == "peer remove" && len(args) == 1:
		if err := s.Remove(args[0]); err != nil {
			return err
		}
		fmt.Println("Peer removed; recoverable from peers/" + args[0] + ".qpeer.revoked. Running servers revoke sessions within two seconds.")
		return nil
	default:
		return fmt.Errorf("invalid arguments; see qcat %s --help", name)
	}
}

type repeated []string

func (r *repeated) String() string     { return strings.Join(*r, ",") }
func (r *repeated) Set(v string) error { *r = append(*r, v); return nil }
func serve(ctx context.Context, source storeOptions, args []string) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	f := flags("serve")
	verbose := f.Bool("verbose", false, "log transport and NAT traversal diagnostics to stderr")
	var tcp, udp, allow repeated
	f.Var(&tcp, "tcp", "PORT=HOST:PORT (repeatable)")
	f.Var(&udp, "udp", "UDP PORT=HOST:PORT or FIRST:LAST=HOST:BASE (repeatable, explicit destinations only)")
	udpIdle := f.Duration("udp-idle-timeout", proxy.DefaultUDPIdleTimeout, "close inactive UDP flows after this duration")
	maxSessions := f.Int("max-sessions-per-identity", tailcat.DefaultMaxSessionsPerIdentity,
		fmt.Sprintf("maximum tunnel sessions per paired identity (%d–%d)", tailcat.MinSessionsPerIdentity, tailcat.MaxSessions))
	f.Var(&allow, "allow-target", "SOCKS target (repeatable, exact match)")
	region := f.Int("region", 0, "DERP region ID")
	dm := f.String("derp-map", "", "DERP map URL")
	export := f.String("export", "", "new public .qpeer file")
	discover := f.Bool("discover", false, "publish and refresh a signed public server record")
	qr := f.Bool("qr", false, "show a pairing QR code on stderr after registration (implies --discover)")
	origin := discoveryFlag(f)
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 {
		return errors.New("unexpected arguments")
	}
	publish := *discover || *qr
	if !publish {
		var provided bool
		f.Visit(func(fl *flag.Flag) {
			if fl.Name == "discovery-url" {
				provided = true
			}
		})
		if provided {
			return errors.New("--discovery-url requires --discover or --qr")
		}
	}
	if *udpIdle <= 0 {
		return errors.New("UDP idle timeout must be positive")
	}
	if *maxSessions < tailcat.MinSessionsPerIdentity || *maxSessions > tailcat.MaxSessions {
		return fmt.Errorf("--max-sessions-per-identity must be between %d and %d", tailcat.MinSessionsPerIdentity, tailcat.MaxSessions)
	}
	s, err := source.standalone(ctx, true)
	if err != nil {
		return err
	}
	udpTargets, err := udpServiceSpecs(udp)
	if err != nil {
		return err
	}
	targets := map[uint16]string{}
	allowed := map[string]bool{}
	for _, entry := range tcp {
		p, target, ok := strings.Cut(entry, "=")
		if !ok {
			return errors.New("--tcp requires PORT=HOST:PORT")
		}
		port, err := strconv.ParseUint(p, 10, 16)
		if err != nil || port < 2 {
			return errors.New("served port must be 2–65535; port 1 is reserved")
		}
		if err = proxy.ValidateServiceTarget(target); err != nil {
			return err
		}
		if _, exists := targets[uint16(port)]; exists {
			return fmt.Errorf("duplicate TCP service port %d", port)
		}
		targets[uint16(port)] = target
		allowed[target] = true
	}
	for _, target := range allow {
		if err := proxy.ValidateServiceTarget(target); err != nil {
			return err
		}
		allowed[target] = true
	}
	if len(allowed) == 0 && len(udpTargets) == 0 {
		return errors.New("specify at least one --tcp, --udp or --allow-target")
	}
	i, _, meta, closeIdentity, err := s.Identity(ctx)
	if err != nil {
		return err
	}
	defer closeIdentity()
	pub, err := i.PublicKey(ctx)
	if err != nil {
		return err
	}
	peerID := protocol.ID(pub).String()
	var link string
	if publish {
		link, err = discovery.URL(*origin, peerID)
		if err != nil {
			return err
		}
	}
	paired, err := s.Peers()
	if err != nil {
		return err
	}
	var mu sync.RWMutex
	authorized := map[protocol.PeerID][]byte{}
	for _, p := range paired {
		authorized[protocol.ID(p.PublicKey)] = p.PublicKey
	}
	// Blinded client peer tags make the protocol enumerate authorized identities
	// rather than index them, so hand it a snapshot iterator over the reloaded
	// map instead of a lookup callback.
	server := transport.Server(i, pub, meta.Node, func(yield func(protocol.PeerID, []byte) bool) {
		mu.RLock()
		defer mu.RUnlock()
		for id, key := range authorized {
			if !yield(id, key) {
				return
			}
		}
	})
	server.RegionID = tailcfg.DERPRegionID(*region)
	server.MaxSessionsPerIdentity = *maxSessions
	server.DERPMapURL = *dm
	server.Logf = transportLogf(*verbose)
	if len(udpTargets) > 0 {
		server.OnUDP, err = proxy.UDPServices(ctx, udpTargets)
		if err != nil {
			return err
		}
		server.UDPIdleTimeout = *udpIdle
		for port := range udpTargets {
			server.ServedUDPPorts = append(server.ServedUDPPorts, filter.PortRange{First: port, Last: port})
		}
	}
	server.ServedTCPPorts = publishedTCPPorts(targets)
	server.OnTCP = func(port uint16) func(net.Conn) {
		if port == 1 {
			return func(c net.Conn) {
				proxy.ServeWithRenewal(c, func(target string) bool { return allowed[target] }, server.OpenRenewal)
			}
		}
		target, ok := targets[port]
		if !ok {
			return nil
		}
		return func(c net.Conn) {
			defer c.Close()
			out, err := net.DialTimeout("tcp", target, 10*time.Second)
			if err != nil {
				return
			}
			defer out.Close()
			tailcat.ProxyConns(c, out)
		}
	}
	if err = server.Start(); err != nil {
		return err
	}
	defer server.Close()
	closeControl, err := control.Start(ctx, s.Dir, "serve", func() any { return server.Status() }, cancel)
	if err != nil {
		return err
	}
	defer closeControl()
	descriptor := config.Peer{Version: config.PeerVersion, Name: meta.Name, PeerID: peerID, PublicKey: pub, Endpoint: server.TailcatAddr()}
	if err = descriptor.Validate(); err != nil {
		return err
	}
	if *export != "" {
		if err = config.WriteNew(*export, descriptor); err != nil {
			return err
		}
	}
	if err = emit(descriptor); err != nil {
		return err
	}
	if publish {
		// A rejected registration must never take an existing SSH path down.
		var publisher sync.WaitGroup
		publisher.Go(func() {
			if err := discovery.Run(ctx, *origin, i, descriptor, discoveryReporter(os.Stderr, link, *qr)); err != nil {
				fmt.Fprintln(os.Stderr, "qcat: discovery stopped, continuing to serve:", err)
			}
		})
		// Keep the signer alive until the publisher has finished withdrawing.
		defer func() {
			cancel()
			publisher.Wait()
		}()
	}
	var identityDone <-chan struct{}
	if monitored, ok := i.(interface{ Done() <-chan struct{} }); ok {
		identityDone = monitored.Done()
	}
	// Reload pairing on every tick. Transient failures retain the last-known-good
	// set; persistent failures still fail closed.
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var reloadState authorizationReload
	for {
		select {
		case <-identityDone:
			return errors.New("identity helper exited; restart qcat to reload the identity")
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			next := reloadAuthorizations(s, os.Stderr, &reloadState, authorized)
			if maps.EqualFunc(authorized, next, bytes.Equal) {
				continue
			}
			server.UpdateAuthorization(func() {
				mu.Lock()
				authorized = next
				mu.Unlock()
			})
		}
	}
}
func client(ctx context.Context, source storeOptions, command string, args []string) error {
	opts, err := parseClientArgs(command, args)
	if err != nil {
		return err
	}
	ctx, cancel := clientContext(ctx)
	defer cancel()
	if opts.exitOnStdinClose {
		// Start before authentication so a vanished supervisor cannot leave
		// a forward running, even if the parent exits during the handshake.
		go func() {
			io.Copy(io.Discard, os.Stdin)
			cancel()
		}()
	}
	s, err := source.open(ctx)
	if err != nil {
		return err
	}
	defer s.close()
	p, err := s.Peer(opts.peer)
	if err != nil {
		return err
	}
	if p.Endpoint == "" {
		return errors.New("peer has no endpoint; pair the server's serve --export descriptor")
	}
	i, kem, _, closeIdentity, err := s.Identity(ctx)
	if err != nil {
		return err
	}
	defer closeIdentity()
	c, err := transport.Client(i, kem, p.PublicKey, p.Endpoint)
	if err != nil {
		return err
	}
	defer c.Close()
	guardClientTrust(ctx, cancel, c, s, opts.peer, p.PublicKey)
	c.Logf = transportLogf(opts.verbose)
	if err = transport.Connect(ctx, c, p.Relay); err != nil {
		return err
	}
	renewCtx, stopRenewal := context.WithCancel(ctx)
	renewDone := make(chan struct{})
	var reportRenewalError func(error)
	if command != "connect" && (!opts.exitOnStdinClose || opts.verbose) {
		reportRenewalError = func(err error) {
			fmt.Fprintln(os.Stderr, "qcat: tunnel recovery/renewal failed; retrying:", err)
		}
	}
	go func() {
		defer close(renewDone)
		transport.Maintain(renewCtx, c, reportRenewalError)
	}()
	defer func() { stopRenewal(); <-renewDone }()
	if command == "connect" {
		// OpenSSH sends its ProxyCommand SIGHUP on normal exit. Handle
		// that here: cancelling the client context tears down the entire
		// userspace TCP stack before the peer can receive our FIN.
		streamCtx, stopStream := signal.NotifyContext(ctx, syscall.SIGHUP)
		defer stopStream()
		// Let a failed stdout write return EPIPE instead of killing the
		// process. A SIGPIPE from another descriptor is not a disconnect.
		pipe := make(chan os.Signal, 1)
		signal.Notify(pipe, syscall.SIGPIPE)
		defer signal.Stop(pipe)
		conn, err := c.DialTCPPort(streamCtx, opts.port)
		if err != nil {
			return err
		}
		go func() {
			io.Copy(conn, os.Stdin)
			if w, ok := conn.(interface{ CloseWrite() error }); ok {
				w.CloseWrite()
			}
		}()
		output := make(chan error, 1)
		go func() {
			_, err := io.Copy(os.Stdout, conn)
			output <- err
		}()
		select {
		case err = <-output:
		case <-streamCtx.Done():
			err = ctx.Err()
		}
		conn.Close()
		// Bound cleanup if the peer has vanished. The original context
		// still interrupts this immediately on trust revocation.
		drain, stop := context.WithTimeout(ctx, 2*time.Second)
		defer stop()
		_ = c.DrainTCP(drain)
		return err
	}
	// Bind before registering the runtime so simultaneous UDP forwards on
	// local port zero each have their own control endpoint.
	var ln net.Listener
	var udp *net.UDPConn
	var addr net.Addr
	name := command + "-" + opts.peer
	if opts.udp {
		udp, err = listenUDP(opts.listen)
		if err != nil {
			return err
		}
		defer udp.Close()
		addr = udp.LocalAddr()
		name = fmt.Sprintf("forward-udp-%d-%s", addr.(*net.UDPAddr).Port, opts.peer)
	} else {
		ln, err = net.Listen("tcp", opts.listen)
		if err != nil {
			return err
		}
		defer ln.Close()
		addr = ln.Addr()
	}
	closeControl, err := s.sessions.StartPeer(ctx, name, opts.peer, func() any { return c.Status() }, cancel)
	if err != nil {
		return err
	}
	defer closeControl()
	if ctx.Err() != nil {
		return nil
	}
	if err := opts.reportListener(os.Stdout, os.Stderr, addr); err != nil {
		return err
	}
	if opts.udp {
		return forwardUDP(ctx, c, udp, opts.port, opts.udpIdle)
	}
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	slots := make(chan struct{}, 128)
	for {
		local, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			local.Close()
			continue
		}
		go func() {
			defer func() { <-slots }()
			defer local.Close()
			remote, err := c.DialTCPPort(ctx, 1)
			if err != nil {
				return
			}
			defer remote.Close()
			if opts.target != "" {
				remote, err = proxy.Dial(ctx, remote, opts.target)
				if err != nil {
					return
				}
			}
			tailcat.ProxyConns(local, remote)
		}()
	}
}
