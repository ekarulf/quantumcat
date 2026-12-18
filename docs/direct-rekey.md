# Testing renewal through the SOCKS listener

A healthy direct tunnel can renew while DERP is offline. The
[renewal protocol](../PROTOCOL.md#renewal-over-socks5) still requires an
authenticated v1 exchange. The normal CLI and Apple clients use the
[paired server's TCP port 1](../DESIGN.md#renewal-availability-decision).

## Local integration test

Run from the repository root with Go 1.27.5 or later. The test starts
local DERP and STUN servers and uses software identities. It needs permission
to open local sockets.

```sh
go test -race -count=1 ./internal/transport -run '^TestDirectSOCKSRenewal$'
go test -race -count=1 ./internal/transport -run '^TestDirectSOCKSRenewal$' -args -rekey-lease=200s
```

[TestDirectSOCKSRenewal](../internal/transport/direct_rekey_test.go) uses
the production client, SOCKS handler, shared bootstrap worker and WireGuard
PSK installation. It runs once with CLI dialing and once with a simulated
packet device. In packet mode one external TCP stack originates both the
renewal socket and a long-lived application connection. Both connect to
the same server on TCP port 1. The ordinary SOCKS connection reaches an
allowlisted echo server and retains its source port across renewals.

| Scenario | What the test checks |
| --- | --- |
| Healthy direct route | Both requests reach the SOCKS service without an explicit DERP handshake send. |
| Stream drops after the server commits | The client sends the same finish through DERP and the server installs once. |
| DERP and STUN offline, stream drops after commit | A replacement SOCKS stream recovers the acknowledgement. Both peers agree on the new PSK. |
| Previous lease expires | The original application TCP stream still echoes data. The peer remains direct and reports a later WireGuard handshake. |

The longer run also spans the pinned WireGuard implementation's 180-second
traffic-key rejection interval. A probe or handshake timestamp alone cannot
identify the active PSK or the moment an old receive key retires. See
[recovery guarantees](../DESIGN.md#226-pq-forward-secrecy-and-renewal-recovery).

The legacy-server test `TestDirectTunnelExpiresDuringRelayOutage` omits the
renewal listener. Once the relay goes down, traffic and probes alone cannot
keep the session alive.

## Native Apple path

Run `bash ios/Tests/run-bridge.sh` on macOS to exercise the Swift–Go
connection bridge with a native IPv6 loopback socket. The packet device
fixture and loopback test cannot verify VPN routing. Use the
[signed-device checks](../ios/README.md) to exercise a real packet tunnel
while an application uses the same SOCKS listener. Check route replacement,
multiple peers, interface loss and cancellation during shutdown.
