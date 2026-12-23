package chromeproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	checkingServers = "Checking…"
	checkTimeout    = 10 * time.Second
	checkHost       = "example.org"
	checkRequest    = "CONNECT " + checkHost + ":443 HTTP/1.1\r\nHost: " + checkHost + ":443\r\n\r\n"
	checkGET        = "GET / HTTP/1.1\r\nHost: " + checkHost + "\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
	checkHeaderMax  = 16 << 10
	checkBodyMax    = 64 << 10
)

// ServerCheck belongs to one VPN session. Only an explicit Request sends
// traffic. Neither the caller nor the proxy can choose text for the report.
type ServerCheck struct {
	mu     sync.Mutex
	wake   chan struct{}
	done   <-chan struct{}
	result string
}

type serverCheckKey struct{}

// WithServerCheck attaches a control to a session without starting a check.
func WithServerCheck(ctx context.Context, c *ServerCheck) context.Context {
	return context.WithValue(ctx, serverCheckKey{}, c)
}

// Request queues at most one check, including any check already in progress.
// It returns false if the worker is unavailable or busy.
func (c *ServerCheck) Request() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.wake == nil || c.result == checkingServers {
		return false
	}
	select {
	case <-c.done:
		return false
	default:
	}
	c.result = checkingServers
	c.wake <- struct{}{} // One buffered slot, empty whenever idle.
	return true
}

// Result returns only status codes, byte counts and fixed labels, or "" before the first check.
func (c *ServerCheck) Result() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.result
}

func runServerChecks(ctx context.Context, pool *peerPool, hasHome bool) {
	c, _ := ctx.Value(serverCheckKey{}).(*ServerCheck)
	if c == nil {
		return
	}
	timeline := diagnostics(ctx).timeline()
	wake := make(chan struct{}, 1)
	c.mu.Lock()
	c.wake, c.done = wake, ctx.Done()
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.wake, c.done = nil, nil
		if c.result == checkingServers {
			c.result = "Canceled"
			timeline.add("Server check canceled")
		}
		c.mu.Unlock()
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-wake:
			timeline.add("Server check started")
			result := checkRemoteServers(ctx, pool, hasHome)
			if ctx.Err() != nil {
				return
			}
			c.mu.Lock()
			c.result = result
			timeline.add("Server check · " + result)
			c.mu.Unlock()
		}
	}
}

func checkRemoteServers(ctx context.Context, pool *peerPool, hasHome bool) string {
	// Snapshot slots rather than candidates so offline peers keep their
	// policy numbers. Never use the home server or a direct Wi-Fi grant.
	var peers []Peer
	if pool != nil {
		pool.mu.Lock()
		peers = append(peers, pool.slots...)
		pool.mu.Unlock()
	}
	if hasHome && len(peers) != 0 {
		peers = peers[1:]
	}
	if len(peers) == 0 {
		return "No remote servers"
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	results := make([]string, len(peers))
	var checks sync.WaitGroup
	for i, peer := range peers {
		label := strconv.Itoa(i+1) + " "
		if peer == nil {
			results[i] = label + "not ready"
			continue
		}
		checks.Go(func() { results[i] = label + checkRemoteServer(ctx, peer, nil) })
	}
	checks.Wait()
	return strings.Join(results, " · ")
}

// Production passes nil for the platform trust roots. Tests trust only their local fixture.
func checkRemoteServer(ctx context.Context, peer Peer, roots *x509.CertPool) string {
	if ctx.Err() != nil {
		return "canceled"
	}
	conn, err := peer.DialTCPPort(ctx, Port)
	if err != nil || conn == nil {
		return checkFailure(ctx, "dial", err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, ok := ctx.Deadline()
	if !ok || conn.SetDeadline(deadline) != nil || ctx.Err() != nil {
		return "connection stopped"
	}
	if n, err := io.WriteString(conn, checkRequest); err != nil || n != len(checkRequest) {
		return checkFailure(ctx, "write", err)
	}
	// A CONNECT response is only the proxy's answer. On success, consume
	// bounded headers before starting TLS on this same qcat stream.
	br := bufio.NewReaderSize(conn, 512)
	line, err := br.ReadSlice('\n')
	if err != nil {
		return checkFailure(ctx, "reply", err)
	}
	var status responseStatus
	code, _ := status.consume(line)
	if code == 0 || bytes.IndexByte(line, '\r') != len(line)-2 {
		return "invalid reply"
	}
	if code != http.StatusOK {
		return "HTTP " + strconv.Itoa(int(code))
	}
	for remaining := checkHeaderMax - len(line); ; {
		header, err := br.ReadSlice('\n')
		if err != nil {
			return checkFailure(ctx, "proxy headers", err)
		}
		remaining -= len(header)
		if remaining < 0 || len(header) < 2 || bytes.IndexByte(header, '\r') != len(header)-2 {
			return "invalid reply"
		}
		if len(header) == 2 {
			break
		}
	}
	if br.Buffered() != 0 {
		return "invalid reply"
	}

	// Use the connected stream directly. No independent DNS lookup, proxy
	// selection, redirects, retries, cookies or browser data are involved.
	secure := tls.Client(conn, &tls.Config{ServerName: checkHost, RootCAs: roots, MinVersion: tls.VersionTLS12})
	if err := secure.HandshakeContext(ctx); err != nil {
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return "TLS certificate failed"
		}
		return checkFailure(ctx, "TLS", err)
	}
	if n, err := io.WriteString(secure, checkGET); err != nil || n != len(checkGET) {
		return checkFailure(ctx, "HTTPS write", err)
	}
	// Bound both the header parser and the total wire bytes to allow for
	// chunk framing. Exhausting the wire budget must not look like EOF.
	wire := &io.LimitedReader{R: secure, N: checkHeaderMax}
	response, err := http.ReadResponse(bufio.NewReader(wire), nil)
	if err != nil {
		return checkFailure(ctx, "HTTPS response", err)
	}
	wire.N = checkBodyMax + checkHeaderMax
	defer func() {
		// Close the one-shot transport first so Body.Close cannot drain an
		// oversized or stalled response before the result becomes available.
		conn.Close()
		response.Body.Close()
	}()
	if response.StatusCode < 200 || response.StatusCode > 599 {
		return "invalid HTTPS reply"
	}
	if response.ContentLength > checkBodyMax {
		return "HTTPS body too large"
	}
	n, err := io.Copy(io.Discard, io.LimitReader(response.Body, checkBodyMax+1))
	if n > checkBodyMax || wire.N == 0 {
		return "HTTPS body too large"
	}
	if err != nil {
		return checkFailure(ctx, "HTTPS body", err)
	}
	return "HTTPS " + strconv.Itoa(response.StatusCode) + " (" + strconv.FormatInt(n, 10) + " B)"
}

func checkFailure(ctx context.Context, stage string, err error) string {
	var timed net.Error
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) ||
		(errors.As(err, &timed) && timed.Timeout()) {
		return stage + " timeout"
	}
	return stage + " failed"
}
