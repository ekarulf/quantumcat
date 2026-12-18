package proxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"
)

func TestRenewalDispatch(t *testing.T) {
	for _, target := range []string{RenewalTarget, "REKEY.qcat.invalid:1", "rekey.qcat.invalid.:1"} {
		for _, live := range []bool{false, true} {
			local, remote := net.Pipe()
			done := make(chan struct{})
			opened, released := false, false
			// A replacement stream can begin with a finish. The exact proof
			// bytes are checked by the worker, outside the SOCKS parser.
			finish := append([]byte("QCAT\x01\x03\x00\x60"), make([]byte, 96)...)
			ack := bytes.Clone(finish)
			ack[5] = 4
			go func() {
				defer close(done)
				ServeWithRenewal(remote, func(string) bool {
					t.Error("reserved service reached proxy forwarding policy")
					return false
				}, func(net.Addr) (func([]byte) []byte, func(), bool) {
					opened = true
					return func(in []byte) []byte {
						if !bytes.Equal(in, finish) {
							t.Error("changed bytes or wrong frame direction")
						}
						return ack
					}, func() { released = true }, live
				})
			}()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			c, err := Dial(ctx, local, target)
			cancel()
			success := live && target == RenewalTarget
			if success != (err == nil) {
				t.Fatalf("live=%t target=%s, err=%v", live, target, err)
			}
			if success {
				c.SetDeadline(time.Now().Add(time.Second))
				for range 2 {
					if _, err := c.Write(finish); err != nil {
						t.Fatal(err)
					}
					got := make([]byte, len(ack))
					if _, err := io.ReadFull(c, got); err != nil || !bytes.Equal(got, ack) {
						t.Fatalf("bad reply: %v", err)
					}
				}
				// A server frame on the request path must close the stream.
				if _, err := c.Write(ack[:8]); err != nil {
					t.Fatal(err)
				}
				if _, err := c.Read(ack); err != io.EOF {
					t.Fatalf("wrong-direction frame did not close connection: %v", err)
				}
				c.Close()
			}
			<-done
			if opened != (target == RenewalTarget) || success != released {
				t.Fatalf("live=%t target=%q opened=%t released=%t", live, target, opened, released)
			}
		}
	}
}
