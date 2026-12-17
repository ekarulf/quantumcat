package protocol

import (
	"bytes"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
)

func TestValidClientHelloForSigning(t *testing.T) {
	s, c, _, _, now := fixture(t)
	recorder := &recordingIdentity{Identity: c.identity}
	pub, err := recorder.PublicKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	local, server := ID(pub), ID(s.Public)
	keys := Keys{WG: [32]byte{1}, Disco: [32]byte{2}}
	client, signed, err := NewClient(t.Context(), recorder, software.NewKEM, s.Public, keys, s.Keys, now)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	msg := recorder.msg
	if recorder.label != ClientContext || !ValidClientHelloForSigning(msg, local, server, now) {
		t.Fatal("rejected NewClient signing request")
	}
	if ValidFrame(msg) || !ValidFrame(signed) || ValidClientHelloForSigning(signed, local, server, now) {
		t.Fatal("confused signing input with signed network packet")
	}
	other := ID([]byte("different pairing"))
	if ValidClientHelloForSigning(msg, other, server, now) || ValidClientHelloForSigning(msg, local, other, now) {
		t.Fatal("accepted an unrelated pairing")
	}
	for _, offset := range []time.Duration{-121, -120, 120, 121} {
		want := offset >= -120 && offset <= 120
		if ValidClientHelloForSigning(msg, local, server, now.Add(offset*time.Second)) != want {
			t.Errorf("incorrect freshness decision at %d seconds", offset)
		}
	}
	for _, b := range [][]byte{nil, []byte("arbitrary message"), msg[:len(msg)-1], append(bytes.Clone(msg), 0)} {
		if ValidClientHelloForSigning(b, local, server, now) {
			t.Errorf("accepted invalid length %d", len(b))
		}
	}
	for name, change := range map[string]func([]byte){
		"magic":    func(m []byte) { m[0] ^= 1 },
		"version":  func(m []byte) { m[4]++ },
		"kind":     func(m []byte) { m[5] = ServerHello },
		"length":   func(m []byte) { m[7]++ },
		"tag":      func(m []byte) { m[8] ^= 1 },
		"wg":       func(m []byte) { clear(m[40:72]) },
		"disco":    func(m []byte) { clear(m[72:104]) },
		"nonce":    func(m []byte) { m[104] ^= 1 },
		"server":   func(m []byte) { m[136] ^= 1 },
		"reserved": func(m []byte) { m[168] = 1 },
		"kem":      func(m []byte) { m[208], m[209] = 0xff, 0xff },
	} {
		b := bytes.Clone(msg)
		change(b)
		if ValidClientHelloForSigning(b, local, server, now) {
			t.Errorf("accepted invalid %s", name)
		}
	}
}
