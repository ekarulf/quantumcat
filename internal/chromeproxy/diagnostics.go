package chromeproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
)

// Diagnostics collects counters for a single VPN session. The zero value is
// ready to use. Do not share it across sessions or persist it.
type Diagnostics struct {
	// Set before use to share the VPN's in-memory events across routes.
	Timeline *Timeline `json:"-"`
	mu       sync.Mutex
	s        DiagnosticSnapshot
	// Subsequent writes on a busy stream do not take the snapshot lock.
	sentBytes, receivedBytes atomic.Int64
}

// DiagnosticSnapshot contains no addresses, request data or raw errors.
// Accepted includes connections dropped at the concurrency limit (Busy).
// Waited counts streams held for a route. Resumed counts those released
// to a candidate, even if the subsequent dial fails. NoPeer counts streams
// rejected without a route, excluding cancellation during a network change.
// Dial and byte counters cover forwarded proxy traffic only. Direct requests
// use the direct counter.
type DiagnosticSnapshot struct {
	Peers                  [maxServers]string // Connection phase in regular (non-home) policy order.
	Accepted, Busy, NoPeer int64
	Waited, Resumed        int64
	Attempts, Opened       int64
	Timeouts, Failed       int64 // disjoint outcomes, excluding successful opens
	// One-based indices in the configured non-home list. Zero means no
	// such attempt/open yet, or a home proxy. Order survives peer outages.
	LastAttempt, LastOpened int64
	// Streams with at least one successful write to the proxy / browser.
	Sent, Received int64
	// Successful writes in the same directions, including CONNECT and the
	// proxy reply. Count a half-closed stream until both copies have ended.
	SentBytes, ReceivedBytes, ProxyActive int64
	// Most recently recognized first HTTP/1.x response code, or zero.
	LastStatus int64
}

type diagnosticsKey struct{}

// WithDiagnostics attaches passive counters to Run or Frontend.Serve.
func WithDiagnostics(ctx context.Context, d *Diagnostics) context.Context {
	return context.WithValue(ctx, diagnosticsKey{}, d)
}

func diagnostics(ctx context.Context) *Diagnostics {
	d, _ := ctx.Value(diagnosticsKey{}).(*Diagnostics)
	return d
}

func (d *Diagnostics) Snapshot() DiagnosticSnapshot {
	d.mu.Lock()
	defer d.mu.Unlock()
	s := d.s
	s.SentBytes = d.sentBytes.Load()
	s.ReceivedBytes = d.receivedBytes.Load()
	return s
}

func (d *Diagnostics) record(update func(*DiagnosticSnapshot)) {
	if d != nil {
		d.mu.Lock()
		update(&d.s)
		d.mu.Unlock()
	}
}

// Attach the policy position before the pool filters out offline servers.
// Never wrap a direct path, which needs its own eligibility and revocation.
type slotPeer struct {
	Peer
	slot int64
}

func (d *Diagnostics) dial(ctx context.Context, peer Peer, trace streamTrace) (net.Conn, error) {
	if d == nil {
		return peer.DialTCPPort(ctx, Port)
	}
	tag, _ := peer.(slotPeer)
	d.record(func(s *DiagnosticSnapshot) {
		s.Attempts++
		s.LastAttempt = tag.slot
	})
	var label string
	if trace.log != nil {
		label = serverLabel(tag.slot)
		trace.event(label + " connecting to port 4750")
	}
	conn, err := peer.DialTCPPort(ctx, Port)
	var ne net.Error
	timeout := err != nil && (errors.Is(ctx.Err(), context.DeadlineExceeded) ||
		errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()))
	var result string
	d.record(func(s *DiagnosticSnapshot) {
		switch {
		case err == nil:
			s.Opened++
			s.LastOpened = tag.slot
			result = " connected"
		case timeout:
			s.Timeouts++
			result = " connection timed out"
		default:
			s.Failed++
			result = " connection failed"
			if ctx.Err() == context.Canceled {
				result = " connection canceled"
			}
		}
	})
	trace.event(label + result)
	return conn, err
}

func (d *Diagnostics) proxy(ctx, home context.Context, client, server net.Conn, trace streamTrace) {
	if d == nil {
		relayProxy(client, server, trace, nil, nil, nil)
		return
	}
	d.record(func(s *DiagnosticSnapshot) { s.ProxyActive++ })
	// Each worker owns one count. The end callbacks serialize only at
	// copy completion, so the second can read both totals before FIN drain.
	var sent, received int64
	var ends sync.Mutex
	var first string
	done := func(upload bool, err error) {
		ends.Lock()
		defer ends.Unlock()
		direction := "download"
		if upload {
			direction = "upload"
		}
		end := direction + " " + copyEndReason(ctx, home, err)
		if first == "" {
			first = end
			trace.event("First direction stopped · " + end)
			return
		}
		d.record(func(s *DiagnosticSnapshot) { s.ProxyActive-- })
		trace.event(fmt.Sprintf("Closed · %s · %s · sent %d B · received %d B", first, end, sent, received))
	}
	// Never inspect outgoing data. The response observer consumes at most
	// 13 bytes, even when the status line is spread across many writes.
	var status responseStatus
	readStatus := true
	relayProxy(client, server, trace, func(p []byte) bool {
		n := int64(len(p))
		if sent == 0 {
			// A snapshot must include the bytes of every counted first write.
			d.record(func(s *DiagnosticSnapshot) {
				d.sentBytes.Add(n)
				s.Sent++
			})
			trace.event("First bytes sent to proxy")
		} else {
			d.sentBytes.Add(n)
		}
		sent += n
		return true
	}, func(p []byte) bool {
		n := int64(len(p))
		if received == 0 {
			d.record(func(s *DiagnosticSnapshot) {
				d.receivedBytes.Add(n)
				s.Received++
			})
			trace.event("First reply bytes delivered")
		} else {
			d.receivedBytes.Add(n)
		}
		received += n
		if readStatus {
			code, more := status.consume(p)
			readStatus = more
			if code != 0 {
				d.record(func(s *DiagnosticSnapshot) { s.LastStatus = int64(code) })
				trace.event("Proxy HTTP " + strconv.Itoa(int(code)))
			}
		}
		return true
	}, done)
	// Both copy workers have joined. A silent close distinguishes a failed
	// exchange from one that's still waiting for a response.
	if sent != 0 && received == 0 {
		trace.event("Closed without a reply")
	}
}

// Closing both sockets on cancellation may produce EOF, a closed descriptor
// or another transport error. Check the lifetimes before interpreting it.
func copyEndReason(ctx, home context.Context, err error) string {
	var ne net.Error
	switch {
	case ctx.Err() != nil:
		return "route canceled"
	case home != nil && home.Err() != nil:
		return "home revoked"
	case err == nil || errors.Is(err, io.EOF):
		return "EOF"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "timeout"
	case errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe):
		return "closed"
	default:
		return "copy failed"
	}
}

// Match "HTTP/1.1 200 " or HTTP/1.0, without buffering any bytes.
type responseStatus struct {
	pos  uint8
	code uint16
}

func (s *responseStatus) consume(p []byte) (code uint16, more bool) {
	const prefix = "HTTP/1."
	for _, b := range p {
		switch {
		case s.pos < uint8(len(prefix)) && b == prefix[s.pos]:
		case s.pos == 7 && (b == '0' || b == '1'):
		case s.pos == 8 && b == ' ':
		case s.pos >= 9 && s.pos <= 11 && b >= '0' && b <= '9':
			s.code = s.code*10 + uint16(b-'0')
		case s.pos == 12 && (b == ' ' || b == '\r') && s.code >= 100 && s.code <= 599:
			return s.code, false
		default:
			return 0, false
		}
		s.pos++
	}
	return 0, true
}
