package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/coder/websocket"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/wsconn"
	"tailscale.com/types/key"
)

type allowPacket = func(src, dst key.NodePublic, size int) bool

// The stock native handler implements DERP fast start as well as the ordinary
// HTTP upgrade. Install the policy below that handler, on the hijacked stream.
type filteredUpgrade struct {
	http.ResponseWriter
	allow allowPacket
	mesh  bool
}

type filteredConn struct {
	net.Conn
	input io.Reader
}

func (c *filteredConn) Read(p []byte) (int, error) { return c.input.Read(p) }

func (w filteredUpgrade) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	c, rw, err := http.NewResponseController(w.ResponseWriter).Hijack()
	if err != nil {
		return nil, nil, err
	}
	// Feed *all* pre-read data through the same filter. A fast-start
	// ClientInfo and the first SendPacket may already be in the HTTP buffer.
	input := &frameFilter{r: rw.Reader, allowed: w.allow, mesh: w.mesh}
	fc := &filteredConn{Conn: c, input: input}
	return fc, bufio.NewReadWriter(bufio.NewReader(fc), rw.Writer), nil
}

func relayHandler(s *derpserver.Server, allow allowPacket) http.Handler {
	native := derpserver.Handler(s)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			native.ServeHTTP(filteredUpgrade{ResponseWriter: w, allow: allow}, r)
			return
		}
		// A WebSocket carries DERP *inside* its message stream, so apply
		// the exact same reader after deframing. No raw fallback route.
		c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
			Subprotocols:    []string{"derp"},
			OriginPatterns:  []string{"*"},
			CompressionMode: websocket.CompressionDisabled,
		})
		if err != nil {
			return
		}
		defer c.CloseNow()
		if c.Subprotocol() != "derp" {
			c.Close(websocket.StatusPolicyViolation, "expected derp subprotocol")
			return
		}
		wc := wsconn.NetConn(r.Context(), c, websocket.MessageBinary, r.RemoteAddr)
		input := filterFrames(bufio.NewReader(wc), allow)
		s.Accept(r.Context(), wc, bufio.NewReadWriter(bufio.NewReader(input), bufio.NewWriter(wc)), r.RemoteAddr)
	})
}
