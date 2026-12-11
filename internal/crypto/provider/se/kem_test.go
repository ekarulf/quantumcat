package se

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/crypto/provider"
)

// This process models one Swift helper's single ephemeral key slot. Its test
// key identifies both the process and the generation, and is its own test
// ciphertext. Refusing to overwrite an occupied slot detects abandoned keys
// that were returned to the cache without being cleared.
func TestKEMHelperChild(t *testing.T) {
	if os.Getenv("QCAT_TEST_KEM_HELPER") != "1" {
		return
	}
	var key []byte
	var generation uint32
	for {
		var size uint32
		if err := binary.Read(os.Stdin, binary.BigEndian, &size); err != nil {
			os.Exit(0)
		}
		if size == 0 || size > 32768 {
			os.Exit(2)
		}
		request := make([]byte, size)
		if _, err := io.ReadFull(os.Stdin, request); err != nil {
			os.Exit(2)
		}
		reply := []byte{0}
		switch request[0] {
		case 2: // Load the signing identity.
		case 3:
			reply = append(reply, "identity-public"...)
		case 5:
			if key != nil {
				reply = []byte{1}
				break
			}
			generation++
			key = binary.BigEndian.AppendUint32(nil, uint32(os.Getpid()))
			key = binary.BigEndian.AppendUint32(key, generation)
		case 6:
			if key == nil {
				reply = []byte{1}
			} else {
				reply = append(reply, key...)
			}
		case 7:
			if key == nil || !bytes.Equal(request[1:], key) {
				reply = []byte{1}
			} else {
				reply = append(reply, key...)
			}
			key = nil
		case 8:
			key = nil
		default:
			os.Exit(2)
		}
		if err := binary.Write(os.Stdout, binary.BigEndian, uint32(len(reply))); err != nil {
			os.Exit(2)
		}
		if _, err := os.Stdout.Write(reply); err != nil {
			os.Exit(2)
		}
	}
}

type kemWorkers struct {
	identity *Identity
	children map[uint32]*Helper
	ctx      context.Context
}

func newKEMWorkers(t *testing.T) *kemWorkers {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	t.Cleanup(cancel)
	w := &kemWorkers{children: make(map[uint32]*Helper), ctx: ctx}
	i, err := openIdentity(ctx, []byte("reference"), func(context.Context) (*Helper, error) {
		cmd := exec.Command(os.Args[0], "-test.run=^TestKEMHelperChild$")
		cmd.Env = append(os.Environ(), "QCAT_TEST_KEM_HELPER=1")
		h, err := start(cmd)
		if err == nil {
			w.children[uint32(cmd.Process.Pid)] = h
		}
		return h, err
	})
	t.Cleanup(func() {
		if i != nil {
			i.Close()
		}
		for _, h := range w.children {
			h.Close()
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	w.identity = i
	return w
}

func (w *kemWorkers) newKey(t *testing.T) (provider.KEM, []byte, *Helper) {
	t.Helper()
	k, err := w.identity.NewKEM(w.ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(k.Destroy)
	pub, err := k.PublicKey(w.ctx)
	if err != nil || len(pub) != 8 {
		t.Fatalf("helper public key = %x, err = %v", pub, err)
	}
	h := w.children[binary.BigEndian.Uint32(pub)]
	if h == nil {
		t.Fatal("public key came from an unexpected helper")
	}
	return k, pub, h
}

func TestKEMWorkerReusesProcessAndRetiresHandles(t *testing.T) {
	w := newKEMWorkers(t)
	abandoned, first, worker := w.newKey(t)
	abandoned.Destroy()
	next, second, reused := w.newKey(t)
	if reused != worker || bytes.Equal(first, second) {
		t.Fatal("abandoned key's worker did not produce a fresh key")
	}
	abandoned.Destroy()
	if _, err := abandoned.PublicKey(w.ctx); err == nil {
		t.Fatal("retired handle read the new key")
	}
	if _, err := abandoned.Decapsulate(w.ctx, second); err == nil {
		t.Fatal("retired handle consumed the new key")
	}
	if got, err := next.Decapsulate(w.ctx, second); err != nil || !bytes.Equal(got, second) {
		t.Fatalf("live handle decapsulation = %x, err = %v", got, err)
	}
	next.Destroy()
	last, third, reused := w.newKey(t)
	if reused != worker || bytes.Equal(second, third) {
		t.Fatal("completed handshake did not reuse its worker with a fresh key")
	}
	last.Destroy()
	w.identity.Close()
	select {
	case <-worker.Done():
	case <-w.ctx.Done():
		t.Fatal("closing identity left the idle KEM helper running")
	}
}

func TestOverlappingKEMHandlesKeepTheirOwnKeys(t *testing.T) {
	w := newKEMWorkers(t)
	a, first, workerA := w.newKey(t)
	b, second, workerB := w.newKey(t)
	if workerA == workerB || bytes.Equal(first, second) {
		t.Fatal("overlapping handles shared a worker or key")
	}
	for n, tc := range []struct {
		handle provider.KEM
		key    []byte
	}{{b, second}, {a, first}} {
		if got, err := tc.handle.Decapsulate(w.ctx, tc.key); err != nil || !bytes.Equal(got, tc.key) {
			t.Fatalf("overlapping decapsulation %d = %x, err = %v", n, got, err)
		}
		tc.handle.Destroy()
	}
}

func TestDeadCachedKEMWorkerIsReplaced(t *testing.T) {
	w := newKEMWorkers(t)
	k, first, dead := w.newKey(t)
	k.Destroy()
	if err := dead.cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-dead.Done():
	case <-w.ctx.Done():
		t.Fatal("KEM helper did not exit")
	}
	next, second, replacement := w.newKey(t)
	if dead == replacement || bytes.Equal(first, second) {
		t.Fatal("dead helper was not replaced with a fresh key")
	}
	if got, err := next.Decapsulate(w.ctx, second); err != nil || !bytes.Equal(got, second) {
		t.Fatalf("replacement helper decapsulation = %x, err = %v", got, err)
	}
}
