// Package protocol implements Quantumcat's version 1 authenticated PSK bootstrap.
package protocol

import (
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"io"
	"iter"
	"strings"
)

const (
	Version          = 1
	MaxPacket        = 32768
	ClientHello      = 1
	ServerHello      = 2
	ClientFinish     = 3
	ServerAccepted   = 4
	hashSize         = sha512.Size384
	proofSize        = sha512.Size384
	helloSize        = 32*6 + 8 + mlkem.EncapsulationKeySize1024
	serverSize       = 32*4 + mlkem.CiphertextSize1024 + mldsa.MLDSA87SignatureSize + proofSize
	transcriptSize   = len(transcriptDomain) + 1 + 32*4 + mlkem.CiphertextSize1024 + helloSize
	ClientContext    = "qcat-handshake-client-v1"
	ServerContext    = "qcat-handshake-server-v1"
	peerIDDomain     = "qcat-peer-v1" // Frozen independently of Version.
	peerTagDomain    = "qcat-peer-tag-v1"
	transcriptDomain = "qcat-transcript-v1"
)

type PeerID [32]byte

func ID(pub []byte) PeerID {
	return sha512.Sum512_256(append([]byte(peerIDDomain), pub...))
}
func (p PeerID) String() string {
	return "qpeer:" + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(p[:])
}
func ParseID(s string) (PeerID, error) {
	var p PeerID
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.TrimPrefix(s, "qpeer:"))
	if err != nil || len(b) != 32 {
		return p, errors.New("invalid PeerID")
	}
	copy(p[:], b)
	return p, nil
}

// peerTag blinds a stable PeerID for transmission. ClientHello carries this tag
// instead of the PeerID itself so that a DERP operator cannot read a long-lived
// pseudonymous identifier off the bootstrap path; the fresh per-handshake nonce
// keys the HMAC, so separate client instances present unrelated tags.
//
// The tag is a wire pseudonym, never a credential. The nonce travels in the
// clear beside it, so anyone already holding a candidate PeerID or ML-DSA public
// key can recompute a tag and test it. ML-DSA-87 remains the only client
// authenticator.
func peerTag(id PeerID, nonce []byte) [32]byte {
	m := hmac.New(sha512.New384, nonce)
	m.Write([]byte(peerTagDomain))
	m.Write(id[:])
	return [32]byte(m.Sum(nil)[:32])
}

// Lookup returns the ML-DSA public key authorized for id, or nil when id is
// unknown or revoked. Blinded tags already require the server to enumerate its
// authorized peers, so enumeration is the single authorization interface and no
// separate lookup callback can drift from it.
func Lookup(peers iter.Seq2[PeerID, []byte], id PeerID) []byte {
	if peers == nil {
		return nil
	}
	for candidate, pub := range peers {
		if candidate == id {
			return pub
		}
	}
	return nil
}

type Keys struct{ WG, Disco [32]byte }

func frame(kind byte, payload []byte) []byte {
	b := make([]byte, 8, 8+len(payload))
	copy(b, "QCAT")
	b[4] = Version
	b[5] = kind
	binary.BigEndian.PutUint16(b[6:], uint16(len(payload)))
	return append(b, payload...)
}
func Parse(b []byte) (byte, []byte, error) {
	if !ValidFrame(b) {
		return 0, nil, errors.New("invalid handshake frame")
	}
	return b[5], b[8:], nil
}

func validHeader(b []byte) bool {
	return len(b) >= 8 && len(b) <= MaxPacket && string(b[:4]) == "QCAT" &&
		b[4] == Version && int(binary.BigEndian.Uint16(b[6:8])) == len(b)-8
}

// ValidFrame performs the allocation-free framing checks that are safe to run
// before a packet enters the bounded bootstrap queue.
func ValidFrame(b []byte) bool {
	return validHeader(b) && len(b)-8 == payloadSize(b[5])
}

func payloadSize(kind byte) int {
	switch kind {
	case ClientHello:
		return helloSize + mldsa.MLDSA87SignatureSize
	case ServerHello:
		return serverSize
	case ClientFinish, ServerAccepted:
		return hashSize + proofSize
	default:
		return -1
	}
}

// ReadFrame reads exactly one signed v1 protocol frame from a stream.
// Check the sender and fixed payload length before allocating the body.
func ReadFrame(r io.Reader, fromClient bool) ([]byte, error) {
	var header [8]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return nil, err
	}
	kind := header[5]
	n := payloadSize(kind)
	if string(header[:4]) != "QCAT" || header[4] != Version ||
		n != int(binary.BigEndian.Uint16(header[6:])) || n+8 > MaxPacket ||
		fromClient != (kind == ClientHello || kind == ClientFinish) {
		return nil, errors.New("invalid handshake frame header or direction")
	}
	packet := make([]byte, 8+n)
	copy(packet, header[:])
	if _, err := io.ReadFull(r, packet[8:]); err != nil {
		return nil, err
	}
	return packet, nil
}
func join(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}
func verify(pub []byte, label string, msg, sig []byte) bool {
	if len(pub) != mldsa.MLDSA87PublicKeySize || len(sig) != mldsa.MLDSA87SignatureSize {
		return false
	}
	p, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pub)
	return err == nil && mldsa.Verify(p, msg, sig, &mldsa.Options{Context: label}) == nil
}

// transcript returns the canonical transcript bytes and their SHA-384 digest.
// Both come from one function so the signature and key schedule cannot drift:
// the server signs the bytes, while confirmation and session state use the
// digest.
func transcript(hello []byte, server PeerID, keys Keys, nonce, ct []byte) ([]byte, [hashSize]byte) {
	// Cover the complete signed hello so future fields cannot be authenticated
	// by the client yet omitted from the server's attestation and key schedule.
	b := join([]byte(transcriptDomain), []byte{Version}, server[:],
		keys.WG[:], keys.Disco[:], nonce, ct, hello)
	return b, sha512.Sum384(b)
}
