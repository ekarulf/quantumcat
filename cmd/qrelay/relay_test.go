package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/coder/websocket"
	"tailscale.com/derp"
	"tailscale.com/derp/derpserver"
	"tailscale.com/types/key"
)

func nativeRelayRequest(t *testing.T, addr string) (net.Conn, *http.Request) {
	t.Helper()
	// A client must survive the mesh watcher's five-second retry interval.
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	t.Cleanup(cancel)
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	// DERP's Recv sets its own read deadlines. Bound the whole exchange.
	context.AfterFunc(ctx, func() { conn.Close() })
	req, err := http.NewRequestWithContext(ctx, "GET", "http://"+addr+"/derp", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "DERP")
	return conn, req
}

// Use a single connection per peer. Automatic reconnection would hide a
// filter that disconnected a client when dropping a packet.
func dialTestRelay(t *testing.T, addr string, ws bool) (net.Conn, *bufio.ReadWriter) {
	t.Helper()
	if ws {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		t.Cleanup(cancel)
		sock, _, err := websocket.Dial(ctx, "ws://"+addr+"/derp", &websocket.DialOptions{
			Subprotocols: []string{"derp"},
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sock.CloseNow() })
		if sock.Subprotocol() != "derp" {
			t.Fatalf("unexpected WebSocket protocol %q", sock.Subprotocol())
		}
		conn := websocket.NetConn(ctx, sock, websocket.MessageBinary)
		return conn, bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	}

	conn, req := nativeRelayRequest(t, addr)
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("DERP upgrade returned %s", resp.Status)
	}
	return conn, bufio.NewReadWriter(br, bufio.NewWriter(conn))
}

func relayTestPeer(t *testing.T, addr string, priv key.NodePrivate, ws bool) *derp.Client {
	t.Helper()
	conn, rw := dialTestRelay(t, addr, ws)
	c, err := derp.NewClient(priv, conn, rw, t.Logf)
	if err != nil {
		t.Fatal(err)
	}
	expectRelayRegistration(t, c)
	return c
}

// ServerInfo is sent after registration. Wait for it before sending to c.
func expectRelayRegistration(t *testing.T, c *derp.Client) {
	t.Helper()
	msg, err := c.Recv()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := msg.(derp.ServerInfoMessage); !ok {
		t.Fatalf("expected DERP server info, received %T", msg)
	}
}

// Coalesce the HTTP request, ClientInfo and two packets into a single TCP
// write, as they can already be buffered by net/http at hijack time.
func sendFastStartBatch(t *testing.T, addr string, relayKey, blocked, allowed key.NodePublic) key.NodePublic {
	t.Helper()
	conn, req := nativeRelayRequest(t, addr)
	var batch bytes.Buffer
	req.Header.Set(derp.FastStartHeader, "1")
	if err := req.Write(&batch); err != nil {
		t.Fatal(err)
	}
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(&batch))
	c, err := derp.NewClient(key.NewNode(), conn, rw, t.Logf, derp.ServerPublicKey(relayKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Send(blocked, []byte("blocked")); err != nil {
		t.Fatal(err)
	}
	if err := c.Send(allowed, []byte("after")); err != nil {
		t.Fatal(err)
	}
	if _, err := batch.WriteTo(conn); err != nil {
		t.Fatal(err)
	}
	expectRelayRegistration(t, c)
	return c.PublicKey()
}

func TestRelayPacketPolicy(t *testing.T) {
	trusted := key.NewNode()
	policy := newPolicy(map[key.NodePublic]string{trusted.Public(): "server"})
	s := derpserver.New(key.NewNode(), t.Logf)
	t.Cleanup(func() { s.Close() })
	server := httptest.NewServer(relayHandler(s, policy.allow))
	t.Cleanup(server.Close)
	addr := server.Listener.Addr().String()
	host := relayTestPeer(t, addr, trusted, false)
	a := relayTestPeer(t, addr, key.NewNode(), false)
	b := relayTestPeer(t, addr, key.NewNode(), true)

	send := func(src, dst *derp.Client, data string) {
		t.Helper()
		if err := src.Send(dst.PublicKey(), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	expect := func(dst *derp.Client, src key.NodePublic, data string) {
		t.Helper()
		msg, err := dst.Recv()
		if err != nil {
			t.Fatal(err)
		}
		p, ok := msg.(derp.ReceivedPacket)
		if !ok || p.Source != src || string(p.Data) != data {
			t.Fatalf("expected %q from %v, received %#v", data, src, msg)
		}
	}

	for range 2 {
		send(a, host, "before")
		expect(host, a.PublicKey(), "before")
		send(a, b, "blocked")
		// The relay handles frames from a in order. Once host sees "after",
		// a leaked packet would already be ahead of the marker in b's queue.
		send(a, host, "after")
		expect(host, a.PublicKey(), "after")
		send(host, b, "marker")
		expect(b, host.PublicKey(), "marker")
		a, b = b, a
	}
	fast := sendFastStartBatch(t, addr, s.PublicKey(), b.PublicKey(), host.PublicKey())
	expect(host, fast, "after")
	send(host, b, "fast marker")
	expect(b, host.PublicKey(), "fast marker")
	usage := policy.servers[trusted.Public()]
	if got := usage.in.Load(); got != uint64(len("beforeafterbeforeafterafter")) {
		t.Errorf("admitted inbound bytes = %d", got)
	}
	if got := usage.out.Load(); got != uint64(len("markermarkerfast marker")) {
		t.Errorf("admitted outbound bytes = %d", got)
	}
	if got := policy.denied.Load(); got != 3 {
		t.Fatalf("denied %d packets, want 3", got)
	}

	// Both the native and WebSocket streams remain open across the swap.
	registered := map[key.NodePublic]bool{b.PublicKey(): true}
	policy.publishRegistry(registered, time.Now())
	send(a, b, "admitted")
	expect(b, a.PublicKey(), "admitted")
	send(b, a, "reply")
	expect(a, b.PublicKey(), "reply")
	policy.registry.Store(nil)
	send(b, a, "revoked")
	send(b, host, "still pinned")
	expect(host, b.PublicKey(), "still pinned")
	send(host, a, "after revocation")
	expect(a, host.PublicKey(), "after revocation")
	if got := policy.denied.Load(); got != 4 {
		t.Fatalf("denied %d packets after revocation, want 4", got)
	}
}

func TestRelayRejectsMismatchedClientKey(t *testing.T) {
	trusted := key.NewNode().Public()
	s := derpserver.New(key.NewNode(), t.Logf)
	t.Cleanup(func() { s.Close() })
	policy := newPolicy(map[key.NodePublic]string{trusted: "server"})
	server := httptest.NewServer(relayHandler(s, policy.allow))
	t.Cleanup(server.Close)
	_, rw := dialTestRelay(t, server.Listener.Addr().String(), false)
	n, err := derp.ReadFrameTypeHeader(rw.Reader, derp.FrameServerKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(io.Discard, rw.Reader, int64(n)); err != nil {
		t.Fatal(err)
	}
	// A valid ClientInfo from a different key cannot authenticate as trusted.
	box := key.NewNode().SealTo(s.PublicKey(), []byte(`{"version":2}`))
	if err := derp.WriteFrame(rw.Writer, derp.FrameClientInfo, append(trusted.AppendTo(nil), box...)); err != nil {
		t.Fatal(err)
	}
	if _, err := rw.ReadByte(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected relay to close before ServerInfo, got %v", err)
	}
}
