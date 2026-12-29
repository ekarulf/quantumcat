# Upstream provenance

Networking library subset from github.com/tailscale/tailcat main,
commit 9245129f1affd5b4b838e36ea0a2276bf83fd4c4. BSD-3-Clause license retained.
Optional SSH/file-server and CLI code is omitted.

Client.Status and TestStatusReportsPeers are backported from Tailcat PR #216
(05532c34e38ddb994294451acc41ffdd764828ec). The base revision is unchanged.
The client also checks for a missing backend and for Close in progress before
reading the engine. Status reports a snapshot and cannot prove LAN reachability.

Both local Go modules use the Tailscale, WireGuard, and gVisor versions from
this revision. The networking subset includes upstream's DERP map handling,
proxy and WebSocket support, netstack shutdown changes, and legacy client
restart handling. Quantumcat keeps its authenticated bootstrap and full-length
per-peer PSKs. Upstream's experimental hybrid WireGuard mode is outside this
mirror.

On Windows, the userspace fake TUN advertises a batch size of two. This selects
the larger receive buffer in the pinned wireguard-go, giving magicsock enough
room to deliver authenticated DERP bootstrap frames to the callback. When
updating either dependency, run the authenticated tunnel and renewal tests on
Windows to verify that full-size frames still reach the callback.

Quantumcat modifications add a bounded DERP bootstrap callback, disable Meow
authorization when that callback is configured, gate client WireGuard peer
configuration until authentication, and support per-client PSKs. Additional
hooks expire/revoke peers. Addresses use fd7a:7163:6174::/48. Review these
changes against the pinned upstream commit when updating.

The server enables subnet processing only when OnTCPForward or OnUDPForward
is set. This lets the local IPv6 stack answer ICMPv6 Echo Requests for the
server's QuantumCat address. With subnet processing enabled, netstack treats
that address as a subnet destination and proxies the ping through the host.

Authenticated installation now reports success/failure to the bootstrap layer
before acknowledgements are sent. Rejected admissions invalidate protocol acceptance retry state.

Client.RefreshNetwork rebinds outer sockets and refreshes path discovery without
replacing the device or application sockets. Client.Probe checks encrypted TSMP
round trips with bounded-by-context retries; qcat uses these for wake/outage recovery.

Server.OpenRenewal binds an authenticated tunnel stream to the installed
node. Both carriers share the bootstrap worker, queue limits, protocol
callback and lifecycle checks. BootstrapInvalidate removes stale offers
and receipts when a node is removed. UpdateAuthorization orders map
changes with installation and cached replies. Client.Renewal wraps the
original bootstrap callback for established sessions. In PacketDevice mode
the caller supplies DialRenewal using its own TCP stack.

Renewal updates an existing peer's PSK and validity callback in place, checks
its PQ identity owner and discovery key, and retains active WireGuard traffic
keys and sockets. Client.Renew schedules a fresh WireGuard handshake after
installing the acknowledged PSK; it does not recreate the device or netstack.

The upstream AllowClient hook also gates authenticated peer installation.
DisconnectClient clears authentication, PSK, and validity state and synchronizes
the WireGuard device.

An optional Client.PacketDevice connects an external IPv6 stack to the
authenticated client. In this mode the engine passes local replies to that
device and permits only the paired server's /128. NodeAddress exposes the
same derivation to the iOS and macOS route installers. Preserve the default netstack
path for CLI clients. Exercise both internal/mobile and internal/transport
when updating the engine, including the DERP bootstrap with a batch size of two.
The local module manifest is tidied for the retained networking subset.

Authenticated admission hooks run off the bootstrap worker with one pending
decision per key and at most 64 pending decisions. Expiry and renewal continue
while a hook is blocked; shutdown rejects pending installs without waiting for
the hooks. Install, disconnect, eviction, and expiry serialize changes to peer state.
Legacy admissions retain their per-key slot until the hook returns, and reject
stale approval after disconnect or shutdown. A fresh retry consults the policy
again after the cancelled hook has finished.

Server.MaxSessionsPerIdentity accepts 16 through 4096. Zero selects the default
of 256. The server allows up to 4,096 authenticated sessions in total.
It indexes clients by tunnel IPv6 address for outbound packets and rejects
address collisions before eviction. Joining or restarting clients receive
an individual endpoint advertisement. Changes to local endpoints still
trigger advertisements to all peers.

Client.RecheckDirect reuses the sealed endpoint advertisement after network
changes even when STUN returns an unchanged candidate list. It sends TSMP
and explicit disco probes without another rebind. Only the dedicated iOS and macOS
packet providers enable netns interface binding, using the physical route
supplied by NWPathMonitor. CLI and mobile clients back off from one second
to 128 seconds between retries while relayed. Client.IsDirect lets health
checks cancel a pending retry without sending extra discovery packets.
Keep the direct → DERP → direct stream test when updating magicsock.
