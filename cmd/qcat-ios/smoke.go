//go:build darwin && !ios && qcat_bridge_test && cgo

package main

/*
#include <stdint.h>
*/
import "C"

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/ekarulf/quantumcat/internal/config"
	"github.com/ekarulf/quantumcat/internal/crypto/provider/software"
	"github.com/ekarulf/quantumcat/internal/mobile"
	"github.com/ekarulf/quantumcat/internal/protocol"
	"github.com/ekarulf/quantumcat/internal/transport"
	"github.com/tailscale/wireguard-go/tun"
	"github.com/tailscale/wireguard-go/tun/netstack"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/netcheck"
	"tailscale.com/net/stun"
	"tailscale.com/syncs"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/wgengine/filter"
)

const echoPort = 2222

// BridgeSmoke runs one test per process. Swift calls qc_test_stop after
// closing its client, including on partial setup failure.
var smokeCleanup []func()

// The host test has no Network Extension interface. Feed a one-shot IPv6
// echo server to the test-only Swift connection factory instead.
//
//export qc_test_renewal_port
func qc_test_renewal_port() C.uint16_t {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return 0
	}
	smokeCleanup = append(smokeCleanup, func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.Copy(conn, conn)
	}()
	return C.uint16_t(ln.Addr().(*net.TCPAddr).Port)
}

//export qc_test_renewal_stream
func qc_test_renewal_stream(handle C.uint64_t, routed C.int32_t) *C.char {
	s := lookup(handle)
	if s == nil {
		return C.CString("missing renewal session")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := s.DialRenewalForBridgeTest(ctx)
	if err != nil {
		if routed == 0 && ctx.Err() == nil {
			return nil
		}
		return C.CString(err.Error())
	}
	defer conn.Close()
	if routed == 0 {
		return C.CString("missing route allowed renewal")
	}
	if err := echoBlock(conn, 3); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

//export qc_test_stop
func qc_test_stop() {
	for i := len(smokeCleanup) - 1; i >= 0; i-- {
		smokeCleanup[i]()
	}
	smokeCleanup = nil
}

//export qc_test_server
func qc_test_server(ptr *C.uint8_t, length C.int32_t) *C.char {
	peer, err := startSmokeServer(view(ptr, length, config.MaxFile))
	return encoded(peer, err)
}

func startSmokeServer(descriptor []byte) (config.Peer, error) {
	var client config.Peer
	if err := json.Unmarshal(descriptor, &client); err != nil {
		return config.Peer{}, err
	}
	if err := client.Validate(); err != nil {
		return config.Peer{}, err
	}
	// Register Go's test flags so the network test hook can be installed.
	if len(smokeCleanup) == 0 {
		testing.Init()
		restore := netcheck.HookStartCaptivePortalDetection.SetForTest(func(context.Context, *netcheck.Client, *tailcfg.DERPMap, tailcfg.DERPRegionID, func(bool)) (<-chan struct{}, func()) {
			return syncs.ClosedChan(), func() {}
		})
		smokeCleanup = append(smokeCleanup, restore)
	}
	quiet := func(string, ...any) {}
	relay := derpserver.New(key.NewNode(), quiet)
	https := httptest.NewTLSServer(derpserver.Handler(relay))
	smokeCleanup = append(smokeCleanup, func() { relay.Close(); https.Close() })
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return config.Peer{}, err
	}
	smokeCleanup = append(smokeCleanup, func() { pc.Close() })
	go serveLocalSTUN(pc)

	id, err := software.Generate()
	if err != nil {
		return config.Peer{}, err
	}
	smokeCleanup = append(smokeCleanup, id.Destroy)
	public, err := id.PublicKey(context.Background())
	if err != nil {
		return config.Peer{}, err
	}
	server := transport.Server(id, public, key.NewNode(), func(yield func(protocol.PeerID, []byte) bool) {
		yield(protocol.ID(client.PublicKey), client.PublicKey)
	})
	server.Logf = quiet
	server.Region = &tailcfg.DERPRegion{RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
		Name: "test", RegionID: 1, HostName: "127.0.0.1", IPv4: "127.0.0.1", IPv6: "none",
		DERPPort: https.Listener.Addr().(*net.TCPAddr).Port, STUNPort: pc.LocalAddr().(*net.UDPAddr).Port,
		STUNTestIP: "127.0.0.1", InsecureForTests: true,
	}}}
	server.ServedTCPPorts = []filter.PortRange{{First: echoPort, Last: echoPort}}
	server.OnTCP = func(port uint16) func(net.Conn) {
		if port != echoPort {
			return nil
		}
		return func(c net.Conn) { defer c.Close(); io.Copy(c, c) }
	}
	if err := server.Start(); err != nil {
		return config.Peer{}, err
	}
	smokeCleanup = append(smokeCleanup, func() { server.Close() })
	return config.Peer{Version: config.PeerVersion, Name: "home", PeerID: protocol.ID(public).String(),
		PublicKey: public, Endpoint: server.TailcatAddr()}, nil
}

func serveLocalSTUN(pc *net.UDPConn) {
	var buf [2048]byte
	for {
		n, addr, err := pc.ReadFromUDPAddrPort(buf[:])
		if err != nil {
			return
		}
		if txid, err := stun.ParseBindingRequest(buf[:n]); err == nil {
			pc.WriteToUDPAddrPort(stun.Response(txid, addr), addr)
		}
	}
}

// Swift calls the fixture serially. Keep exactly one TCP connection per
// handle so a second call tests the original stream, never a fresh dial.
var smokeStreams = make(map[C.uint64_t]net.Conn)

//export qc_test_echo
func qc_test_echo(handle C.uint64_t, local *C.char) *C.char {
	if err := smokeEcho(handle, C.GoString(local)); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

func smokeEcho(handle C.uint64_t, local string) error {
	s := lookup(handle)
	if s == nil {
		return errors.New("unknown tunnel handle")
	}
	if conn := smokeStreams[handle]; conn != nil {
		return echoBlock(conn, 2)
	}
	// Model the phone's IP stack outside the tunnel. Its only path to the
	// server is through the same qc_send/qc_receive functions used on iOS.
	dev, phone, err := netstack.CreateNetTUN([]netip.Addr{netip.MustParseAddr(local)}, nil, mobile.MTU)
	if err != nil {
		return err
	}
	inbound, outbound := make(chan struct{}), make(chan struct{})
	smokeCleanup = append(smokeCleanup, func() {
		<-inbound // qc_close has already unblocked qc_receive.
		dev.Close()
		<-outbound
	})
	go func() {
		defer close(outbound)
		slab := make([]byte, mobile.MTU+2*tun.ReadPacketSpacing)
		var packets [1]tun.ReadPacket
		for {
			n, err := dev.Read(slab, packets[:])
			if err != nil {
				return
			}
			for _, p := range packets[:n] {
				qc_send(handle, (*C.uint8_t)(&slab[p.Offset]), C.int32_t(p.Size))
			}
		}
	}()
	go func() {
		defer close(inbound)
		capacity := qc_receive_capacity()
		buf := make([]byte, capacity)
		for {
			n := int(qc_receive(handle, (*C.uint8_t)(&buf[0]), capacity))
			if n == 0 {
				return
			}
			if _, err := dev.Write([][]byte{buf[:n]}, 0); err != nil {
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	dst := netip.AddrPortFrom(netip.MustParseAddr(s.RemoteAddress), echoPort)
	conn, err := phone.DialContextTCPAddrPort(ctx, dst)
	if err != nil {
		return err
	}
	smokeStreams[handle] = conn
	smokeCleanup = append(smokeCleanup, func() {
		delete(smokeStreams, handle)
		conn.Close()
	})
	if err := echoBlock(conn, 0); err != nil {
		return err
	}
	if err := s.RenewForBridgeTest(ctx); err != nil {
		return fmt.Errorf("renew: %w", err)
	}
	return echoBlock(conn, 1)
}

func echoBlock(conn net.Conn, marker byte) error {
	if err := conn.SetDeadline(time.Now().Add(15 * time.Second)); err != nil {
		return err
	}
	msg := bytes.Repeat([]byte{0, 1, 2, marker}, 4096)
	if _, err := conn.Write(msg); err != nil {
		return err
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if !bytes.Equal(got, msg) {
		return errors.New("corrupted TCP echo")
	}
	return nil
}
