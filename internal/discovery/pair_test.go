package discovery

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
)

func TestInvitationBoundary(t *testing.T) {
	ident, r, _ := fixture(t)
	link, _ := URL(DefaultOrigin, r.ID)
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	text := link + "#pair=" + token
	inv, err := parseInvitation(DefaultOrigin, text)
	if err != nil || inv.link != link || inv.channel == token {
		t.Fatal("invalid invitation")
	}
	for _, bad := range []string{link, link + "?pair=" + token, text + "=", text + "#", text[:len(text)-1] + "B", strings.Replace(text, "qcat.dev", "example.org", 1), text + "\n"} {
		if _, err := parseInvitation(DefaultOrigin, bad); err == nil {
			t.Fatal("accepted malformed or foreign invitation")
		}
	}
	if _, _, err := parseLink(text); err == nil {
		t.Fatal("private invite accepted as a public link")
	}
	msg := pairRequest{link, inv.channel, r.Node, r.Disco, "laptop", r.PublicKey, r.Nonce}
	encrypted, err := inv.seal(t.Context(), ident, requestContext, msg)
	if err != nil {
		t.Fatal(err)
	}
	var req pairRequest
	if inv.open(encrypted, requestContext, &req, &req.PublicKey) != nil || req.Name != "laptop" {
		t.Fatal("valid request rejected")
	}
	if bytes.Contains(encrypted, r.PublicKey) {
		t.Fatal("sent client key in plaintext")
	}
	if inv.open(encrypted, decisionContext, &req, &req.PublicKey) == nil {
		t.Fatal("reflected request")
	}
	other, _, _ := fixture(t)
	forged, err := inv.seal(t.Context(), other, requestContext, msg)
	if err != nil || inv.open(forged, requestContext, &req, &req.PublicKey) == nil {
		t.Fatal("unverified client signature")
	}
	encrypted[10] ^= 1
	if inv.open(encrypted, requestContext, &req, &req.PublicKey) == nil {
		t.Fatal("accepted tampered request")
	}
}

func TestInteractivePairing(t *testing.T) {
	for _, mode := range []string{"server-first", "client-first", "deny", "decline-client", "expired", "cancel", "failed-save", "bad-decision", "bad-request", "bad-confirm", "wrong-signer", "wrong-digest", "early-approval", "wrong-receipt", "legacy-request"} {
		t.Run(mode, func(t *testing.T) { testPair(t, mode) })
	}
}

// Real TLS and WebSocket connections with a local, untrusted forwarding
// service. No external requests, real device identities or saved grants.
func testPair(t *testing.T, mode string) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	owner, r, dm := fixture(t)
	device, err := software.Generate()
	if err != nil {
		t.Fatal(err)
	}
	defer device.Destroy()
	pub, _ := device.PublicKey(ctx)
	link, _ := URL(DefaultOrigin, r.ID)
	raw, err := r.sign(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	owners := make(chan *websocket.Conn, 1)
	serverDone := make(chan struct{})
	approved := make(chan struct{})
	confirmed := make(chan struct{})
	invitations := make(chan invitation, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch req.URL.Path {
		case "/derpmap.json":
			json.NewEncoder(w).Encode(dm)
		case strings.TrimPrefix(link, DefaultOrigin):
			w.Write(raw)
		case strings.TrimPrefix(link, DefaultOrigin) + "/pair":
			conn, err := websocket.Accept(w, req, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.CloseNow()
			if req.Header.Get("Qcat-Pair-Role") == "server" {
				owners <- conn
				select {
				case <-serverDone:
				case <-ctx.Done():
				}
				return
			}
			defer close(serverDone)
			var peer *websocket.Conn
			select {
			case peer = <-owners:
			case <-ctx.Done():
				return
			}
			inv := <-invitations
			for j, pair := range [][2]*websocket.Conn{{conn, peer}, {conn, peer}, {peer, conn}} {
				if j == 1 && (mode == "deny" || mode == "expired" || mode == "bad-request" || mode == "legacy-request") {
					continue
				}
				if mode == "cancel" && j == 1 {
					<-conn.CloseRead(ctx).Done()
					return
				}
				kind, data, err := pair[0].Read(ctx)
				if err != nil {
					return
				}
				if bytes.Contains(data, pub) || bytes.Contains(data, r.PublicKey) {
					t.Error("identity in cleartext")
				}
				if mode == "bad-request" && j == 0 || mode == "bad-decision" && j == 2 || mode == "bad-confirm" && j == 1 {
					data[0] ^= 1
				}
				if j == 0 && (mode == "early-approval" || mode == "legacy-request") {
					var request pairRequest
					if err := inv.open(data, requestContext, &request, &request.PublicKey); err != nil {
						t.Error(err)
						return
					}
					if mode == "early-approval" {
						digest, _ := digestFor(request)
						early, err := inv.seal(ctx, owner, decisionContext, pairDecision{Request: digest, Approved: true})
						if err != nil || conn.Write(ctx, kind, early) != nil {
							t.Error("could not deliver early approval")
						}
						return
					}
					data, err = inv.seal(ctx, device, "qcat-pair-request-v1", request)
				}
				if j == 1 && (mode == "wrong-signer" || mode == "wrong-digest") {
					var ack pairConfirmation
					if err := inv.open(data, confirmContext, &ack, &pub); err != nil {
						t.Error(err)
						return
					}
					if mode == "wrong-signer" {
						data, err = inv.seal(ctx, owner, confirmContext, ack)
					} else {
						ack.Request[0] ^= 1
						data, err = inv.seal(ctx, device, confirmContext, ack)
					}
				}
				if j == 2 && mode == "wrong-receipt" {
					var d pairDecision
					if err := inv.open(data, decisionContext, &d, &r.PublicKey); err != nil || len(d.Confirmation) != 32 {
						t.Error("missing confirmation receipt")
						return
					}
					d.Confirmation[0] ^= 1
					data, err = inv.seal(ctx, owner, decisionContext, d)
				}
				if err != nil {
					t.Error(err)
					return
				}
				if pair[1].Write(ctx, kind, data) != nil {
					return
				}
				if j == 1 {
					close(confirmed)
				}
			}
		default:
			t.Error("unexpected request")
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	dst, _ := url.Parse(srv.URL)
	c := newClient()
	c.maps = &relayMaps{}
	c.http.Transport = roundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.Fragment != "" || req.URL.RawQuery != "" {
			t.Error("private invitation sent to directory")
		}
		dup := req.Clone(req.Context())
		dup.URL.Host = dst.Host
		return srv.Client().Transport.RoundTrip(dup)
	})
	ready := make(chan string, 1)
	done := make(chan error, 1)
	codes := make(chan string, 1)
	grant := make(chan config.Peer, 1)
	ownerCtx, expire := context.WithCancel(ctx)
	defer expire()
	joinCtx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		done <- c.acceptPairing(ownerCtx, DefaultOrigin, owner, protocol.Keys{WG: [32]byte(r.Node), Disco: [32]byte(r.Disco)}, func(url string) error {
			ready <- url
			return nil
		}, func(prompt context.Context, p config.Peer, code string) (bool, error) {
			codes <- code
			switch mode {
			case "cancel":
				stop()
				<-prompt.Done()
				return false, prompt.Err()
			case "expired":
				expire()
				<-prompt.Done()
				return false, prompt.Err()
			case "deny":
				return false, nil
			case "client-first":
				select {
				case <-confirmed:
				case <-prompt.Done():
					return false, prompt.Err()
				}
			}
			close(approved)
			return true, nil
		}, func(prompt context.Context, p config.Peer) error {
			if mode == "failed-save" {
				return errors.New("save failed")
			}
			grant <- p
			return nil
		})
	}()
	var text, code string
	select {
	case text = <-ready:
	case err := <-done:
		t.Fatal(err)
	case <-ctx.Done():
		t.Fatal("no invitation")
	}
	inv, err := parseInvitation(DefaultOrigin, text)
	if err != nil {
		t.Fatal(err)
	}
	invitations <- inv
	server, joinErr := c.joinPairing(joinCtx, DefaultOrigin, text, device, "laptop", func(prompt context.Context, s string) (bool, error) {
		code = s
		switch mode {
		case "server-first", "decline-client":
			select {
			case <-approved:
			case <-prompt.Done():
				return false, prompt.Err()
			}
			if len(grant) != 0 {
				t.Error("grant before local confirmation")
			}
			return mode == "server-first", nil
		case "deny", "cancel", "expired", "bad-request", "legacy-request", "early-approval":
			<-prompt.Done()
			return false, prompt.Err()
		}
		return true, nil
	})
	err = <-done
	if ctx.Err() != nil {
		t.Fatal("pairing stalled")
	}
	if mode == "bad-request" || mode == "legacy-request" || mode == "early-approval" {
		if len(codes) != 0 {
			t.Fatal("prompted for a modified request")
		}
	} else if len(codes) != 1 || code != <-codes || !regexp.MustCompile(`^[0-9]{3} [0-9]{3}$`).MatchString(code) {
		t.Fatal("wrong verification code")
	}
	success := mode == "server-first" || mode == "client-first"
	if success || mode == "bad-decision" || mode == "wrong-receipt" {
		if err != nil || len(grant) != 1 {
			t.Fatalf("missing grant: %v", err)
		}
		p := <-grant
		if p.Validate() != nil || p.Name != "laptop" || p.Endpoint != "" || !bytes.Equal(p.PublicKey, pub) {
			t.Fatal("wrong device authorized")
		}
	} else if err == nil || len(grant) != 0 {
		t.Fatal("unexpected grant")
	}
	if success {
		if joinErr != nil || server.PeerID != r.ID || server.Endpoint == "" {
			t.Fatalf("wrong approval: %v", joinErr)
		}
		if ref := server.Relay; ref == nil || ref.Network != r.Network || ref.Region != r.Region || ref.Origin != "" {
			t.Fatal("wrong relay provider")
		}
	} else if joinErr == nil || server.PeerID != "" {
		t.Fatal("unexpected server saved")
	}
	if mode == "deny" && !errors.Is(joinErr, errDeclined) {
		t.Fatalf("denial: %v", joinErr)
	}
}
