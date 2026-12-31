package discovery

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/tailscale/tailcat"
)

const (
	PairWindow  = 2 * time.Minute
	openContext = "qcat-pair-open-v1"
	// A v1 server could grant on the request alone. Never let it accept
	// a request from a client that is still waiting for a comparison.
	requestContext  = "qcat-pair-request-v2"
	confirmContext  = "qcat-pair-confirm-v2"
	decisionContext = "qcat-pair-decision-v2"
)

var (
	errInvite      = errors.New("use the complete private invitation from qcat pair")
	errInvalidPair = errors.New("could not verify pairing message")
	errPairClosed  = errors.New("pairing session closed or expired; run qcat pair again")
	errDeclined    = errors.New("pairing declined by the server")
)

// The secret travels only in the QR/link fragment. Neither the discovery GET
// nor the WebSocket handshake sends it. Each terminal session generates a new
// secret, accepts a single request and never resumes after a disconnect.
type invitation struct {
	link, channel string
	box           cipher.AEAD
}

func parseInvitation(origin, text string) (invitation, error) {
	link, token, found := strings.Cut(text, "#pair=")
	host, _, err := parseLink(link)
	if !found || err != nil || host != origin || len(token) != 43 {
		return invitation{}, errInvite
	}
	secret, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(secret) != 32 {
		return invitation{}, errInvite
	}
	defer clear(secret)
	digest := sha256.Sum256(secret)
	block, err := aes.NewCipher(secret)
	if err != nil {
		return invitation{}, err
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return invitation{}, err
	}
	return invitation{link, base64.RawURLEncoding.EncodeToString(digest[:]), box}, nil
}

func (c client) connectPair(ctx context.Context, inv invitation, server provider.Identity) (*websocket.Conn, error) {
	headers := make(http.Header)
	headers.Set("Qcat-Pair-Channel", inv.channel)
	headers.Set("Qcat-Pair-Role", "client")
	if server != nil {
		origin, id, err := parseLink(inv.link)
		if err != nil {
			return nil, err
		}
		issued := c.now().UnixMilli()
		msg, err := json.Marshal([]any{origin, id, inv.channel, issued})
		if err != nil {
			return nil, err
		}
		sig, err := server.Sign(ctx, openContext, msg)
		if err != nil {
			return nil, errors.New("could not sign pairing invitation")
		}
		headers.Set("Qcat-Pair-Role", "server")
		headers.Set("Qcat-Pair-Issued", strconv.FormatInt(issued, 10))
		headers.Set("Qcat-Pair-Signature", base64.StdEncoding.EncodeToString(sig))
	}
	conn, res, err := websocket.Dial(ctx, inv.link+"/pair", &websocket.DialOptions{HTTPClient: c.http, HTTPHeader: headers})
	if err != nil {
		// A raw WebSocket error can contain a URL, remote response or close reason.
		if res != nil {
			switch res.StatusCode {
			case 404:
				return nil, errPairClosed
			case 409:
				return nil, errors.New("pairing invitation already in use or expired; check the server clock")
			case 429:
				return nil, errors.New("too many pairing attempts; try again later")
			}
		}
		return nil, errors.New("could not open pairing session")
	}
	conn.SetReadLimit(maxBody)
	return conn, nil
}

type pairRequest struct {
	Server           string
	Channel          string
	Node, Disco      []byte
	Name             string
	PublicKey, Nonce []byte
}
type pairConfirmation struct {
	Request []byte
}
type pairDecision struct {
	Request      []byte
	Approved     bool
	Confirmation []byte // Digest of the encrypted client confirmation, nil on denial.
}
type signedMessage struct {
	Message   json.RawMessage
	Signature []byte
}

// The code identifies this exact, freshly randomized request. The server
// signs a decision over the same full digest, never just its display digits.
func digestFor(req pairRequest) ([]byte, string) {
	msg, _ := json.Marshal(req)
	sum := sha256.Sum256(msg)
	n := binary.BigEndian.Uint64(sum[:8]) % 1_000_000
	return sum[:], fmt.Sprintf("%03d %03d", n/1000, n%1000)
}

func (inv invitation) seal(ctx context.Context, ident provider.Identity, label string, value any) ([]byte, error) {
	msg, err := json.Marshal(value)
	if err != nil {
		return nil, errInvalidPair
	}
	sig, err := ident.Sign(ctx, label, msg)
	if err != nil {
		return nil, errors.New("could not sign pairing message")
	}
	raw, err := json.Marshal(signedMessage{msg, sig})
	if err != nil || len(raw)+inv.box.Overhead() > maxBody {
		return nil, errInvalidPair
	}
	return inv.box.Seal(nil, nil, raw, []byte(label)), nil
}

func (inv invitation) open(data []byte, label string, value any, key *[]byte) error {
	if len(data) > maxBody {
		return errInvalidPair
	}
	raw, err := inv.box.Open(nil, nil, data, []byte(label))
	if err != nil {
		return errInvalidPair
	}
	var m signedMessage
	if json.Unmarshal(raw, &m) != nil || json.Unmarshal(m.Message, value) != nil {
		return errInvalidPair
	}
	msg, err := json.Marshal(value)
	if err != nil || !bytes.Equal(msg, m.Message) || len(*key) != mldsa.MLDSA87PublicKeySize || len(m.Signature) != mldsa.MLDSA87SignatureSize {
		return errInvalidPair
	}
	k, err := mldsa.NewPublicKey(mldsa.MLDSA87(), *key)
	if err != nil || mldsa.Verify(k, msg, m.Signature, &mldsa.Options{Context: label}) != nil {
		return errInvalidPair
	}
	return nil
}

func readPair(ctx context.Context, conn *websocket.Conn) ([]byte, error) {
	kind, data, err := conn.Read(ctx)
	if err != nil {
		return nil, errPairClosed
	}
	if kind != websocket.MessageBinary {
		return nil, errInvalidPair
	}
	return data, nil
}

// JoinPairing prompts after sending the request. The callback must wait
// for an explicit match or return when its context is cancelled.
func JoinPairing(ctx context.Context, origin, text string, ident provider.Identity, name string, confirm func(context.Context, string) (bool, error)) (config.Peer, error) {
	return newClient().joinPairing(ctx, origin, text, ident, name, confirm)
}

func (c client) joinPairing(ctx context.Context, origin, text string, ident provider.Identity, name string, confirm func(context.Context, string) (bool, error)) (config.Peer, error) {
	var empty config.Peer
	ctx, cancel := context.WithTimeout(ctx, PairWindow)
	defer cancel()
	inv, err := parseInvitation(origin, text)
	if err != nil {
		return empty, err
	}
	if config.CheckName(name) != nil || confirm == nil {
		return empty, errors.New("invalid pairing device or missing verification display")
	}
	server, err := c.fetch(ctx, inv.link)
	if err != nil {
		return empty, err
	}
	ci, err := tailcat.ParseAddr(server.Endpoint)
	if err != nil {
		return empty, errRecord
	}
	key, err := ident.PublicKey(ctx)
	if err != nil || len(key) != mldsa.MLDSA87PublicKeySize || bytes.Equal(key, server.PublicKey) {
		return empty, errors.New("use a separate client identity")
	}
	node, disco := ci.ServerPublic.Raw32(), ci.ServerDiscoPublic.Raw32()
	req := pairRequest{inv.link, inv.channel, node[:], disco[:], name, key, make([]byte, 32)}
	rand.Read(req.Nonce)
	encrypted, err := inv.seal(ctx, ident, requestContext, req)
	if err != nil {
		return empty, err
	}
	conn, err := c.connectPair(ctx, inv, nil)
	if err != nil {
		return empty, err
	}
	defer conn.CloseNow()
	digest, code := digestFor(req)
	if ctx.Err() != nil || conn.Write(ctx, websocket.MessageBinary, encrypted) != nil {
		return empty, errPairClosed
	}
	// A denial or disconnect interrupts the comparison. Require a receipt
	// for our exact confirmation even if the server signs an early approval.
	prompt, stop := context.WithCancel(ctx)
	defer stop()
	type response struct {
		data []byte
		err  error
	}
	replies := make(chan response, 1)
	go func() {
		data, err := readPair(ctx, conn)
		replies <- response{data, err}
		stop()
	}()
	ok, err := confirm(prompt, code)
	var receipt []byte
	if prompt.Err() == nil {
		if err != nil {
			return empty, err
		}
		if !ok {
			return empty, errors.New("pairing cancelled on this device")
		}
		proof, err := inv.seal(ctx, ident, confirmContext, pairConfirmation{digest})
		if err != nil {
			return empty, err
		}
		if ctx.Err() != nil || conn.Write(ctx, websocket.MessageBinary, proof) != nil {
			return empty, errPairClosed
		}
		sum := sha256.Sum256(proof)
		receipt = sum[:]
	}
	reply := <-replies
	if reply.err != nil {
		if receipt != nil {
			return empty, fmt.Errorf("no reply after confirmation, check for an existing grant on the server before retrying: %w", reply.err)
		}
		return empty, reply.err
	}
	var decision pairDecision
	if inv.open(reply.data, decisionContext, &decision, &server.PublicKey) != nil || !bytes.Equal(decision.Request, digest) {
		return empty, errInvalidPair
	}
	if !decision.Approved {
		return empty, errDeclined
	}
	if receipt == nil || !bytes.Equal(decision.Confirmation, receipt) {
		return empty, errInvalidPair
	}
	if ctx.Err() != nil {
		return empty, errPairClosed
	}
	return server, nil
}

// AcceptPairing opens a single invitation against the local server's current
// registration. Approve only prompts the operator. Grant commits the
// authorization after both the operator and the client have confirmed.
func AcceptPairing(ctx context.Context, origin string, ident provider.Identity, keys protocol.Keys, ready func(string) error, approve func(context.Context, config.Peer, string) (bool, error), grant func(context.Context, config.Peer) error) error {
	return newClient().acceptPairing(ctx, origin, ident, keys, ready, approve, grant)
}

func (c client) acceptPairing(ctx context.Context, origin string, ident provider.Identity, keys protocol.Keys, ready func(string) error, approve func(context.Context, config.Peer, string) (bool, error), grant func(context.Context, config.Peer) error) error {
	pub, err := ident.PublicKey(ctx)
	if err != nil {
		return err
	}
	link, err := URL(origin, protocol.ID(pub).String())
	if err != nil {
		return err
	}
	server, err := c.fetch(ctx, link)
	if err != nil {
		return fmt.Errorf("check that qcat serve --discover is running: %w", err)
	}
	ci, err := tailcat.ParseAddr(server.Endpoint)
	if err != nil || !bytes.Equal(pub, server.PublicKey) || ci.ServerPublic.Raw32() != keys.WG || ci.ServerDiscoPublic.Raw32() != keys.Disco {
		return errors.New("registered server keys differ from this server")
	}
	var secret [32]byte
	rand.Read(secret[:])
	text := link + "#pair=" + base64.RawURLEncoding.EncodeToString(secret[:])
	clear(secret[:])
	inv, err := parseInvitation(origin, text)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, PairWindow)
	defer cancel()
	conn, err := c.connectPair(ctx, inv, ident)
	if err != nil {
		return err
	}
	defer conn.CloseNow()
	if err := ready(text); err != nil {
		return err
	}
	data, err := readPair(ctx, conn)
	if err != nil {
		return err
	}
	var req pairRequest
	if inv.open(data, requestContext, &req, &req.PublicKey) != nil || req.Server != link || req.Channel != inv.channel ||
		!bytes.Equal(req.Node, keys.WG[:]) || !bytes.Equal(req.Disco, keys.Disco[:]) || len(req.Nonce) != 32 || bytes.Equal(req.PublicKey, pub) {
		return errInvalidPair
	}
	peer := config.Peer{Version: config.PeerVersion, Name: req.Name, PublicKey: req.PublicKey, PeerID: protocol.ID(req.PublicKey).String()}
	if peer.Validate() != nil {
		return errInvalidPair
	}
	digest, code := digestFor(req)
	// The client may confirm before or after the operator. Stop a pending
	// prompt on invalid input or disconnect, including after confirmation.
	prompt, stop := context.WithCancel(ctx)
	defer stop()
	confirmed := make(chan []byte, 1)
	go func() {
		defer stop()
		proof, err := readPair(prompt, conn)
		var ack pairConfirmation
		if err != nil || inv.open(proof, confirmContext, &ack, &req.PublicKey) != nil || !bytes.Equal(ack.Request, digest) {
			return
		}
		sum := sha256.Sum256(proof)
		watch := conn.CloseRead(prompt)
		confirmed <- sum[:]
		<-watch.Done()
	}()
	ok, err := approve(prompt, peer, code)
	if err != nil {
		return err
	}
	decision := pairDecision{Request: digest, Approved: ok}
	if ok {
		select {
		case <-prompt.Done():
			return errPairClosed
		case decision.Confirmation = <-confirmed:
		}
		if prompt.Err() != nil {
			return errPairClosed
		}
		if err := grant(prompt, peer); err != nil {
			return err
		}
	}
	reply, err := inv.seal(prompt, ident, decisionContext, decision)
	if err != nil || conn.Write(prompt, websocket.MessageBinary, reply) != nil {
		if ok {
			return errors.New("client authorized locally, but the decision could not be delivered; check the client before retrying")
		}
		return errPairClosed
	}
	if !ok {
		return errDeclined
	}
	return nil
}
