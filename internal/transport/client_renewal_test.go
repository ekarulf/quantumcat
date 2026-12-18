package transport

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ekarulf/quantumcat/internal/crypto/provider"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/proxy"
	"github.com/tailscale/tailcat"
	"tailscale.com/types/key"
)

// Both paths drive the same real v1 state machine. Use a pipe and a fake
// clock so the stalled paths can consume their full budget in unit tests.
func renewalPair(t *testing.T) (*tailcat.Client, func([]byte) []byte) {
	t.Helper()
	si, _ := software.Generate()
	ci, _ := software.Generate()
	sp, _ := si.PublicKey(t.Context())
	cp, _ := ci.PublicKey(t.Context())
	node := key.NewNode()
	info := tailcat.ConnInfo{ServerPublic: tailcat.NodePublic{NodePublic: node.Public()},
		ServerDiscoPublic: tailcat.DiscoPublicForNode(node), RegionID: 1}
	keys := 0
	c, err := Client(ci, func(ctx context.Context) (provider.KEM, error) {
		keys++
		return software.NewKEM(ctx)
	}, sp, info.Addr())
	if err != nil {
		t.Fatal(err)
	}
	s := &protocol.Server{Identity: si, Public: sp, Keys: Keys(node),
		Authorized: func(yield func(protocol.PeerID, []byte) bool) { yield(protocol.ID(cp), cp) }}
	t.Cleanup(func() {
		c.Close()
		s.Close()
		si.Destroy()
		ci.Destroy()
		if keys != 1 {
			t.Errorf("generated %d KEM keys in one attempt", keys)
		}
	})
	return c, func(frame []byte) []byte {
		reply, session := s.Handle(t.Context(), c.PublicKey().Raw32(), frame, time.Now())
		if session != nil {
			session.Installed(true)
			clear(session.PSK[:])
		}
		return reply
	}
}

func renewalPipe(fn func([]byte) []byte) (net.Conn, error) {
	a, b := net.Pipe()
	go proxy.ServeWithRenewal(b, nil, func(net.Addr) (func([]byte) []byte, func(), bool) {
		return fn, func() {}, true
	})
	return a, nil
}

func TestRenewalTunnelRedialsWithIdenticalFinish(t *testing.T) {
	for _, direct := range []bool{true, false} {
		name := map[bool]string{true: "direct", false: "unknown"}[direct]
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, handle := renewalPair(t)
				var dials atomic.Int32
				var lost atomic.Pointer[[]byte]
				c.DialRenewal = func(ctx context.Context) (net.Conn, error) {
					n := dials.Add(1)
					return renewalPipe(func(frame []byte) []byte {
						if n > 1 {
							if first := lost.Load(); first == nil || !bytes.Equal(*first, frame) {
								t.Error("replacement stream did not begin with the outstanding finish")
							}
						}
						reply := handle(frame)
						if n == 1 && frame[5] == protocol.ClientFinish {
							lost.Store(&frame)
							return nil // Drop the committed ACK and close the stream.
						}
						return reply
					})
				}
				relay := func(frame []byte) error {
					if direct && frame[5] != protocol.ClientFinish {
						t.Error("sent a hello to DERP despite a working tunnel")
					}
					return net.ErrClosed
				}
				psk, err := renewClient(t.Context(), c, direct, relay, nil)
				if err != nil || psk.IsZero() || dials.Load() != 2 {
					t.Fatalf("renewal failed with %d dials: %v", dials.Load(), err)
				}
			})
		})
	}
}

func TestRenewalStallUsesDERP(t *testing.T) {
	for _, stage := range []string{"dial", "SOCKS", "hello", "finish"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, handle := renewalPair(t)
				var dropped atomic.Pointer[[]byte]
				c.DialRenewal = func(ctx context.Context) (net.Conn, error) {
					switch stage {
					case "dial":
						<-ctx.Done()
						return nil, ctx.Err()
					case "SOCKS":
						a, b := net.Pipe()
						go func() {
							defer b.Close()
							n, _ := io.Copy(io.Discard, b) // No method selection.
							if n != 3 {
								t.Errorf("wrote %d bytes before SOCKS success", n)
							}
						}()
						return a, nil
					default:
						return renewalPipe(func(frame []byte) []byte {
							reply := handle(frame)
							if stage == "hello" || frame[5] == protocol.ClientFinish {
								dropped.Store(&frame)
								return nil
							}
							return reply
						})
					}
				}
				inbox := make(chan []byte, 1)
				first := true
				relay := func(frame []byte) error {
					if first && (stage == "hello" || stage == "finish") {
						if want := dropped.Load(); want == nil || !bytes.Equal(*want, frame) {
							t.Error("DERP fallback changed the outstanding frame")
						}
					}
					first = false
					inbox <- handle(frame)
					return nil
				}
				start := time.Now()
				psk, err := renewClient(t.Context(), c, true, relay, inbox)
				if err != nil || psk.IsZero() || first || time.Since(start) > time.Second {
					t.Fatalf("fallback after %v: %v", time.Since(start), err)
				}
			})
		})
	}
}

func TestRenewalDeadlineAndTrust(t *testing.T) {
	for _, mode := range []string{"timeout", "trust-lost"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c, _ := renewalPair(t)
				var dials atomic.Int32
				c.DialRenewal = func(ctx context.Context) (net.Conn, error) {
					dials.Add(1)
					return nil, net.ErrClosed
				}
				trustErr := errors.New("pairing removed")
				bootstrap := c.Bootstrap
				c.Bootstrap = func(ctx context.Context, send func([]byte) error, recv <-chan []byte) (tailcat.PresharedKey, error) {
					return bootstrap(ctx, func(frame []byte) error {
						if mode == "trust-lost" && dials.Load() > 0 {
							return trustErr
						}
						return send(frame)
					}, recv)
				}
				var sends int
				start := time.Now()
				psk, err := renewClient(t.Context(), c, true, func([]byte) error {
					sends++
					return net.ErrClosed
				}, nil)
				if !psk.IsZero() {
					t.Fatal("unauthenticated PSK")
				}
				if mode == "timeout" {
					if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) != handshakeTimeout || dials.Load() > 26 {
						t.Fatalf("%v after %v, %d dials", err, time.Since(start), dials.Load())
					}
				} else if !errors.Is(err, trustErr) || sends != 0 {
					t.Fatalf("trust bypassed on fallback: %v, %d sends", err, sends)
				}
			})
		})
	}
}

// Keep reading finishes while blackholing every acknowledgement on one
// socket. A write timeout cannot detect this failure.
type silentACKConn struct{ net.Conn }

func (c silentACKConn) Write(b []byte) (int, error) {
	if protocol.ValidFrame(b) && b[5] == protocol.ServerAccepted {
		return len(b), nil
	}
	return c.Conn.Write(b)
}

func TestRenewalRedialsSilentStreamWithoutDERP(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, handle := renewalPair(t)
		var dials, finishes atomic.Int32
		var lost atomic.Pointer[[]byte]
		c.DialRenewal = func(context.Context) (net.Conn, error) {
			if dials.Add(1) == 1 {
				a, b := net.Pipe()
				go proxy.ServeWithRenewal(silentACKConn{b}, nil, func(net.Addr) (func([]byte) []byte, func(), bool) {
					return func(frame []byte) []byte {
						if frame[5] == protocol.ClientFinish {
							finishes.Add(1)
							lost.CompareAndSwap(nil, &frame)
						}
						return handle(frame)
					}, func() {}, true
				})
				return a, nil
			}
			return renewalPipe(func(frame []byte) []byte {
				if first := lost.Load(); first == nil || !bytes.Equal(*first, frame) {
					t.Error("replacement stream changed the outstanding finish")
				}
				return handle(frame)
			})
		}
		start := time.Now()
		psk, err := renewClient(t.Context(), c, true, func([]byte) error { return net.ErrClosed }, nil)
		if err != nil || psk.IsZero() || dials.Load() != 2 || finishes.Load() < 2 || time.Since(start) > 7*time.Second {
			t.Fatalf("after %v, dials=%d finishes=%d: %v", time.Since(start), dials.Load(), finishes.Load(), err)
		}
	})
}

func TestRenewalRejectsBadACKAndReusesStream(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, handle := renewalPair(t)
		var dials, finishes atomic.Int32
		c.DialRenewal = func(context.Context) (net.Conn, error) {
			dials.Add(1)
			var first []byte
			return renewalPipe(func(frame []byte) []byte {
				reply := handle(frame)
				if frame[5] == protocol.ClientFinish {
					if finishes.Add(1) == 1 {
						first = frame
						reply[len(reply)-1] ^= 1
					} else if !bytes.Equal(frame, first) {
						t.Error("stream retry changed the finish")
					}
				}
				return reply
			})
		}
		relay := func([]byte) error { return net.ErrClosed }
		start := time.Now()
		psk, err := renewClient(t.Context(), c, true, relay, nil)
		if err != nil || psk.IsZero() || dials.Load() != 1 || finishes.Load() != 2 || time.Since(start) != time.Second {
			t.Fatalf("renewal after %v, %d dials, %d finishes: %v", time.Since(start), dials.Load(), finishes.Load(), err)
		}
	})
}
