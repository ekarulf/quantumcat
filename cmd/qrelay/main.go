// Command qrelay runs a server-allowlisted DERP relay and a STUN listener.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	qconfig "github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/trust"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/netutil"
	"tailscale.com/derp/derpserver"
	"tailscale.com/envknob"
	"tailscale.com/net/stunserver"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

func main() {
	// Disable inherited debug settings before initiating mesh connections.
	envknob.Setenv("TS_DEBUG_USE_DERP_HTTP", "false")
	if err := os.Unsetenv("SSLKEYLOGFILE"); err != nil {
		log.Fatal(err)
	}
	path := flag.String("config", "qrelay.yaml", "path to the relay YAML file")
	check := flag.Bool("check", false, "validate configuration and trusted exports without starting listeners")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	cfg, err := loadConfig(*path)
	if err != nil {
		log.Fatal(err)
	}
	if *check {
		log.Printf("configuration valid, static_pins=%d registry_configured=%t mesh_peers=%d", len(cfg.Nodes), cfg.RegistryURL != "", len(cfg.MeshPeers))
		return
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serve(ctx, cfg); err != nil {
		log.Fatal(err)
	}
}

// Use the same key and cache layout as derper. Never silently replace an
// unreadable key or rotate the relay identity after a failed startup.
func relayKey(dir string) (key.NodePrivate, error) {
	var state struct{ PrivateKey key.NodePrivate }
	if err := os.MkdirAll(dir, 0700); err != nil {
		return state.PrivateKey, err
	}
	if err := trust.Ancestors(dir); err != nil {
		return state.PrivateKey, err
	}
	if err := trust.Path(dir, true); err != nil {
		return state.PrivateKey, err
	}
	path := filepath.Join(dir, "derper.key")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		state.PrivateKey = key.NewNode()
		return state.PrivateKey, qconfig.WriteNew(path, state)
	}
	if err := qconfig.Read(path, &state, true); err != nil || state.PrivateKey.IsZero() {
		return key.NodePrivate{}, fmt.Errorf("invalid or unreadable DERP key file %s", path)
	}
	return state.PrivateKey, nil
}

func serve(ctx context.Context, cfg *config) error {
	if len(cfg.Nodes) == 0 {
		return errors.New("empty server allowlist")
	}
	private, err := relayKey(cfg.StateDir)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p := newPolicy(cfg.Nodes)
	defer p.report()
	// Upstream's per-client diagnostics include IPs and transport keys.
	s := derpserver.New(private, logger.Discard)
	defer s.Close()
	s.SetTCPWriteTimeout(2 * time.Second)
	mux := http.NewServeMux()
	if len(cfg.MeshPeers) != 0 {
		if err := s.SetMeshKey(cfg.MeshKey); err != nil || !s.HasMeshKey() {
			return errors.New("invalid mesh key")
		}
		mux.Handle(meshPath, meshHandler(s, p))
	}
	registerMap(mux, cfg.publicMap)
	mux.Handle("/derp", relayHandler(s, p.allow))
	mux.HandleFunc("/derp/probe", derpserver.ProbeHandler)
	mux.HandleFunc("/derp/latency-check", derpserver.ProbeHandler)
	mux.HandleFunc("/generate_204", derpserver.ServeNoContent)

	// No HTTP listener. Autocert uses TLS-ALPN-01 with the configured SNI.
	certs := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(cfg.Hostname),
		Cache:      autocert.DirCache(filepath.Join(cfg.StateDir, "certs")),
	}
	tc := certs.TLSConfig()
	tc.MinVersion = tls.VersionTLS12
	s.ModifyTLSConfigToAddMetaCert(tc)
	web := &http.Server{
		Handler: mux, TLSConfig: tc,
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second,
		MaxHeaderBytes: 32 << 10,
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	defer ln.Close()
	stun := stunserver.New(ctx)
	if err := stun.Listen(cfg.STUN); err != nil {
		return err
	}
	defer web.Close()
	if cfg.RegistryURL != "" {
		done := make(chan struct{})
		go func() {
			defer close(done)
			newRegistry(cfg, p).run(ctx)
		}()
		defer func() { cancel(); <-done }()
	}
	errs := make(chan error, 2)
	go func() { errs <- stun.Serve() }()
	go func() { errs <- web.ServeTLS(netutil.LimitListener(ln, 512), "", "") }()
	stopMesh, err := startMesh(ctx, s, cfg.MeshPeers)
	if err != nil {
		return err
	}
	defer stopMesh()
	log.Printf("serving DERP on %s with %d static pins", ln.Addr(), len(cfg.Nodes))
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errs:
			return err
		case <-ticker.C:
			p.report()
		}
	}
}

func registerMap(mux *http.ServeMux, data []byte) {
	if len(data) == 0 {
		return
	}
	mux.HandleFunc("GET /derpmap.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write(data)
	})
}
