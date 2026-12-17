# QuantumCat for macOS

Use a paired server by name from other apps. With **VPN On Demand** enabled,
a compatible app connecting to `mini.qcat.internal` can start the VPN.
The Mac app uses the same protocol as the CLI and iOS app. It keeps its
own Secure Enclave identity and pairings.

This is an experimental Apple Silicon preview for macOS 26 or later.
Use test services and keep SSH host verification or application TLS enabled.
Any process on the Mac can attempt to reach the published ports while the
tunnel is active. Keep the server allowlist small.

## Build and sign

Use Xcode 26 or newer, the macOS SDK, and the Go toolchain from `go.mod`.
From the repository root, run

```sh
./macos/build-bridge.sh
open macos/QuantumCat.xcodeproj
```

Rebuild the archive after changing Go code. Use the **QuantumCat** scheme
on **My Mac**. For development signing, sign in to Xcode and create the
ignored file `macos/Config/Local.xcconfig` with your own values.

```xcconfig
DEVELOPMENT_TEAM = YOURTEAMID
QCAT_BUNDLE_ID = com.example.quantumcat.mac
```

The app and the embedded `.PacketTunnel` extension both need the packet
tunnel capability, `group.<base ID>` App Group, and shared Keychain group
`$(AppIdentifierPrefix)<base ID>.shared`. Use the same team for both.
This project uses a user-context app extension for local development.
Apple limits distribution of this packaging to the Mac App Store. See
[Network Extension provider deployment](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment).

## Pair the Mac

1. Choose **Create Secure Enclave Identity**, then **This Mac → Export Public
   Identity**. Send `mac.qpeer` over a trusted channel. The Mac app keeps an
   opaque key reference in the shared data protection Keychain. It never
   reads the CLI identity or changes the CLI's peers.
2. Compare the full Mac ID before granting access. On the server, pick an
   unused alias and run `qcat peer add mac mac.qpeer`.
3. Obtain the server's public descriptor exported by `qcat serve`. For an
   existing server, use the current descriptor or export it from an already
   paired CLI with `qcat peer show ALIAS > server.qpeer`. For a new test
   server, an example is `qcat serve --tcp 22=127.0.0.1:22 --export server.qpeer`.
4. Choose **Add Server**, import the file, and compare the full server ID
   against `qcat identity show` on the server over a separate trusted channel.
   Pair only if they match. Copy the hostname from the server detail pane.
   Names are lowercased, runs of hyphens and underscores become one hyphen,
   and the first label is limited to 63 characters. If two names collide,
   give one public descriptor a distinct `Name` before importing it.

## Connect individual servers

Select a server in the sidebar, choose **Connect** and confirm its hostname.
The first connection starts the QuantumCat VPN and may interrupt another VPN.
Connecting a second server adds it to the running tunnel. **Disconnect** on a
server page closes only that server’s session. The VPN stops when you disconnect
the last active server.

Under **This Mac**, **Connect All** adds the remaining paired servers and
**Disconnect All** stops the VPN. The sidebar shows each server’s current
status. The macOS VPN settings show the saved profile, which can differ from
the live connections. Adding or disconnecting a server in a running tunnel
keeps the same local IPv6 address and leaves the other sessions open.

## Use VPN On Demand

While disconnected, open **This Mac**, turn on **VPN On Demand** and review
the list of hostnames before approving it. Enabling it saves all currently
paired servers for automatic connections. Existing automatic rules keep their
saved list until you change them. Manual connections affect only the servers
you choose and leave those rules intact.
If another VPN disables the QuantumCat profile, the app shows **On Demand
paused**. Connecting manually resumes the saved rules while starting only
the servers you chose.

- Use the copied hostname with an app that
  [connects by name](https://developer.apple.com/documentation/technotes/tn3151-choosing-the-right-networking-api).
  An app that resolves a name separately and then connects to an IP address
  can miss the trigger even if it uses macOS DNS. If necessary, connect
  manually before using a command like `ssh user@mini.qcat.internal`.
  Network changes alone do not request a connection.
- One matching request starts the saved set of servers. macOS evaluates
  [whole-label suffixes](https://developer.apple.com/documentation/networkextension/neevaluateconnectionrule),
  so a subdomain can wake the VPN too. The tunnel answers only for exact
  paired names whose authenticated routes are ready. The evaluation rule
  uses IPv6 loopback. If a local resolver already answers these private names,
  macOS can consider them reachable and skip activation.
- The [split DNS settings](https://developer.apple.com/documentation/networkextension/nednssettings/matchdomains)
  cover only the selected hostnames. The provider adds an IPv6 host route for
  each ready server and one for its local DNS responder. It adds no default
  route or DNS search suffix. DNS answers contain an IPv6 address with zero
  TTL. Published TCP and UDP ports and the SOCKS5 proxy on TCP port 1 work
  as in the [iOS app](../ios/README.md).
- Turn off **VPN On Demand** before **Disconnect All** to prevent a background
  connection from restarting the VPN. To update the saved list after pairing
  another server, turn it off, disconnect all servers and enable it again.
  To revoke the Mac, remove its alias on the server with `qcat peer remove mac`.

## Inspect a tunnel

Select a connected server in the sidebar. **Tunnel activity** shows the send
path, WireGuard traffic totals, last handshake and last packet sent. These
totals cover all apps using that server's VPN session. The view refreshes
every five seconds while QuantumCat is active. It reads local counters
without sending a probe.

Expand **Transport details** for exact byte counts, recent activity,
endpoints, home relays, the server's WireGuard public key and engine flags.
A direct path can still list a home relay. An idle session can retain its
path. The WireGuard handshake and the verified lease renewal are separate events.

The Mac app and its packet extension use an App Group for paired server
files and a shared Keychain for the Secure Enclave key reference. The CLI
normally keeps its own identity and peers in `~/.config/qcat`. Each client
can be authorized and revoked independently. [`qcat status`](../README.md#status-and-shutdown)
shows sessions managed by the CLI.

## Ping a paired server

Select a connected server and choose **Start** under **Ping6**. The app sends
one ICMPv6 echo per second through that server's encrypted tunnel. The line
shows round-trip time. Each orange mark in the strip is a ping that had no
reply within one second. Drag across the chart to inspect an individual check.

The chart keeps up to two minutes in memory. Average latency uses replies
only. Packet loss counts timeouts divided by completed probes. Pauses and
skipped checks leave gaps. A server without echo support can show 100% loss
while SSH still works. **Stop** freezes the results. Starting again, switching
servers or disconnecting clears the run. Sampling pauses when the panel
is offscreen or the app is inactive.

With the VPN connected, use the copied hostname to check the round trip
to the paired server's virtual IPv6 address.

```sh
ping6 -c 3 mini.qcat.internal
```

Both the app and `qcat serve` need ICMPv6 echo support. The server answers
over the authenticated tunnel. Test published services separately.

## Mosh

With SSH and the [Mosh UDP ports](../README.md#mosh-forwarding-and-socks5)
published, run `mosh mini.qcat.internal` while connected. The app accepts
UDP replies up to 1,452 bytes, including full-screen updates from an IPv4
Mosh server. The outbound UDP payload limit remains 1,232 bytes.

## Verify

After building the bridge, run `./macos/Tests/run.sh`. This tests the real
Network Extension rule objects and DNS packets in memory without saving VPN
settings. Run `./ios/Tests/run-bridge.sh --enclave` for the shared hardware
identity, authenticated sessions, and renewal against temporary local servers.

For an end-to-end check on a signed Mac, start disconnected with On Demand
enabled. Open an unrelated website and confirm the VPN stays idle. Then open
a known web service on the copied hostname in Safari. Confirm the VPN connects.
Once connected, use `dscacheutil -q host -a name mini.qcat.internal` with
the actual hostname to compare the returned IPv6 address with the server pane.
Check `scutil --dns` for only the expected supplemental domains. Turn off
On Demand, disconnect, and confirm a new connection by name leaves the VPN idle.
