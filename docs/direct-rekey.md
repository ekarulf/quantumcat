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

## Checking the traffic transition

Run `go test -race -run '^TestWireGuardTrafficTransition$' ./internal/transport`.
The [in-memory test](../internal/transport/traffic_transition_test.go) starts with
no handshake outstanding and exercises the pinned WireGuard library directly.
It checks which session carries the first UDP datagram after the update,
delays the replacement handshake, observes confirmation on both peers and
checks delivery during and after the old receive window. This complements
the TCP and UDP continuity checks in
[the qcat renewal test](../internal/transport/renew_test.go). Neither a later
timestamp nor a completed qcat renewal identifies the active traffic keys.

## Native Apple path

Run `bash ios/Tests/run-bridge.sh` on macOS to exercise the Swift–Go
connection bridge with a native IPv6 loopback socket. The packet device
fixture and loopback test cannot verify VPN routing. Use the
[signed-device checks](../ios/README.md) to exercise a real packet tunnel
while an application uses the same SOCKS listener. Check route replacement,
multiple peers, interface loss and cancellation during shutdown.

## Signed Mac regression

**This temporarily replaces `/Applications/QuantumCat.app` and interrupts
the selected VPN.** Use a Mac where losing existing sessions is acceptable.
Run locally so a dropped VPN cannot disconnect you from the test machine.
Leave the app, VPN and Xcode project alone during the run.

First check the server fixture and rollback logic without installing an app
or touching a VPN. The Go test uses local network sockets.

```sh
go test -mod=readonly -race -count=1 ./internal/transport -run '^TestSignedRekeyFixture$'
python3 -B macos/Tests/SignedRekey/test_run.py
```

The live test needs Apple Silicon, a Secure Enclave, macOS and Xcode 26 or
later, Python 3, Go from `go.mod`, and permission to replace the app in
`/Applications`. Start with a signed QuantumCat installation and an existing
VPN profile for that app. Have local Apple Development signing credentials
and profiles for the installed app and its packet extension. See
[Mac signing](../macos/README.md#build-and-sign). The runner obtains the
team and bundle ID from the installed signatures.

Run `scutil --nc list` and use the UUID on the QuantumCat row. Choose one
of these commands from the repository root, replacing `SERVICE_UUID`.

```sh
./macos/Tests/SignedRekey/run.py --service SERVICE_UUID
./macos/Tests/SignedRekey/run.py --service SERVICE_UUID --long
```

The default run takes about two minutes plus build time. The long run takes
about five to six minutes plus build time. The runner builds in a private
directory, verifies both signatures, runs the fixture preflight and exchanges
the two app directories atomically. The test host and extension share a fresh
App Group subdirectory. They use a temporary Secure Enclave key reference
and one local server. They leave saved pairings, the normal Keychain
identity and the VPN profile unchanged.

The staged Debug build uses a 20-second renewal interval, the normal
five-second maintenance tick, and the existing loopback-only TLS exception
for the test relay. The server uses a 35-second lease. No command triggers
renewal. One application socket carries random echo traffic throughout.

| Phase | Expected result |
| --- | --- |
| Refuse the reserved SOCKS CONNECT | The shared worker completes the exchange over DERP. |
| Close the stream after installation | DERP recovers the identical finish and cached acknowledgement without reinstalling the key. |
| Restore SOCKS | Both requests use the native tunnel socket. |
| Close DERP and STUN | Direct renewal continues past the prior lease. Both the original and a fresh application socket work. |

The fixture records SOCKS submissions and compares them with requests seen
by the shared worker, whose only other input is DERP. The client must report
a verified renewal after its encrypted probe. The test checks the running
provider, kernel route, direct path, SYNs and native connections that passed
the system proxy check. Long mode requires another renewal and a later
WireGuard handshake beyond the 180-second key rejection interval measured
from the first verified renewal during the outage.

### Restoration

The runner checks the original app and extension signatures and restores
the initial connection state. For a connected profile it checks the running
provider, IPv6 routes and split DNS domains. Use Control-C to interrupt a
test and let restoration finish.

After a hard kill or power loss, check `~/.quantumcat-signed-rekey` before
another run. **Do not delete this directory until the original app is back.**
During the swap, `saved.bundle` holds the original app. Before and after
the swap it can hold the test build. Compare `codesign -dvvv` output for each
copy with the app and extension CDHash values in `recovery.txt`. If necessary,
stop the VPN, preserve the installed copy, restore the verified original
as `/Applications/QuantumCat.app`, reopen it and reconnect. Check
`scutil --nc status SERVICE_UUID` and the running PacketTunnel executable.
