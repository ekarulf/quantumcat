# QuantumCat for macOS

Use a paired server by name from other apps. With **VPN On Demand** enabled,
a compatible app connecting to `mini.qcat.internal` can start the VPN.
The Mac app uses the same protocol as the CLI and iOS app. It keeps its
Secure Enclave identity and pairings separate by default.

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

For optional [iCloud peer sync](../ios/README.md#optional-icloud-peer-sync),
provision the same CloudKit container for both apps and set
`QCAT_ICLOUD_CONTAINER` in each app’s `Config/Local.xcconfig`. Leave it
blank to build without iCloud. Enable **This Mac → iCloud → Sync Server List**
on the Mac and **iCloud → Sync Server List** on the phone or tablet.
If details differ for the same server, open **Paired on This Device → Details
Differ**. Choose **Use iCloud Copy** to update this Mac, or **Use This
Device’s Copy** to update iCloud.
Synced servers need local verification and each device still needs its own
server authorization.

## Pair the Mac

### Request access with a private invitation

1. Choose **Create Secure Enclave Identity** if needed. Keep the server
   running with `qcat serve --discover` and its usual service flags.
2. Run `qcat pair` in a second terminal on the server. Copy the two-minute
   invitation directly from that terminal or obtain it from the operator
   over a trusted, private channel. Choose **Add Server → Paste Server Link**
   on the Mac and paste the entire link, including `#pair=`.
3. Choose **Request pairing** to send this Mac’s public identity and device
   type to the server in an encrypted request. Compare all six digits on
   both screens. If they differ, choose **Cancel** or press Ctrl-C on
   the server.
4. If the codes match and you trust the Mac, click **Codes match** in
   the app. In the server terminal, name the Mac and enter `y`. Either
   side can confirm first. The server grants access to all published
   services only after both sides confirm.
5. QuantumCat verifies the server's signed approval for this request and
   saves the server automatically. Choose **Connect** when you're ready.

To replace an expired or cancelled invitation, run `qcat pair` again.
After approval, cancelling local setup leaves the server's grant in place.

### Exchange public files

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
4. Choose **Add Server → Import Server File** or use a
   [pairing link](#pair-by-link-or-share-a-qr-code). Compare the full server ID
   against `qcat identity show` on the server over a separate trusted channel.
   Pair only if they match. Copy the hostname from the server detail pane.
   Names are lowercased, runs of hyphens and underscores become one hyphen,
   and the first label is limited to 63 characters. If two names collide,
   give one public descriptor a distinct `Name` before importing it.

## Pair by link or share a QR code

For a two-minute invitation that also requests authorization, follow
[Request access with a private invitation](#request-access-with-a-private-invitation).

Add `--qr` to the server command to publish a signed, expiring registration
and print its public link and QR code. Choose **Add Server → Paste Server
Link** and paste the complete `https://discover.qcat.dev/peer/…` link.
**Check server** sends the server ID to the directory. QuantumCat verifies
the registration. Compare the full ID with `qcat identity show` on the
server over a separate trusted channel before choosing **Pair Server**.
Use **Rename Locally** to give the pairing a memorable name.

To share a saved server, choose **Pairing → Show Server QR Code** and
**Check and show QR code**. The Mac checks the current registration
against the saved identity and transport keys. Anyone with the link
can look up the public details while the server maintains its registration.
Each new device must still be authorized separately. The app never publishes
your pairings or Mac identity to discovery. File pairing works offline
and with private relays. Saved pairings survive registration expiry.

New link pairings save the server keys and relay addresses. When you
connect, QuantumCat checks a relay map that's at least an hour old with
`qcat.dev` or `tailcat.dev`. The provider sees your IP address. The check
omits the server ID and skips the discovery directory. If the check fails,
QuantumCat tries saved relays. The pinned keys stay the same. File imports
leave this refresh off.

Before saving a new link pairing, update the Mac app, any CLI that reads
its pairings and all devices sharing the list through iCloud. Older
releases can reject descriptors containing the new `Relay` field.

## Share the Mac identity with the CLI

1. Install a signed build in `/Applications` and use a matching CLI build.
   The CLI recognizes `QuantumCat.app` and numbered TestFlight copies such as
   `QuantumCat 2.app`. It checks the signature and helper version. For
   TestFlight it verifies Apple's TestFlight certificate marker and the signed
   team and application identifiers. Compare the full Mac ID before granting
   server access.
2. In **This Mac**, turn on **Allow qcat CLI access** and choose **Allow**.
   This lets programs running under your account list paired servers and
   connect as this Mac, even when the VPN is off. It includes servers you
   pair later. Granting access also turns on **Use the app’s peers and keys
   by default** for `qcat` and `mosh-qcat`. If access is already on, turn on
   the second switch to follow the examples below.
3. Compare the `PeerID` from the first command with **This Mac → Mac ID**.
   Use the server names from the second command in client commands.

   ```sh
   qcat identity show
   qcat peer list
   qcat peer show mini
   ssh -o 'ProxyCommand=qcat connect mini %p' mini
   mosh-qcat mini
   ```

The server only needs to authorize the Mac ID once. If the app is already
paired, you can use it immediately. The app and shared CLI count against
the same session limit and revoking that ID on the server affects both.
An existing standalone CLI identity and its server authorizations stay
unchanged.

After the first successful authorization, the CLI saves the app's signing
team and bundle ID in `~/Library/Application Support/QuantumCat/cli-signer`.
Upgrades from the same team with the same bundle ID work automatically.
When multiple copies exist, the CLI requires a unique match for the saved
team and bundle ID. A missing trusted app, damaged trust record or ambiguous
choice stops the command. To use standalone storage explicitly, pass
`--app=false`.

When changing developers or bundle IDs, first verify the new signature,
full Mac ID and all server IDs. Keep a backup of the old signer record and
make sure only the intended copy remains in /Applications before resetting
the record and repeating the checks above. Changing the CLI configuration
directory does not reset this trust decision. Never delete the App Group
or Keychain items to switch builds.

After granting access in the Keychain, QuantumCat atomically saves
`{"UseApp":true}` in `cli.json` inside its App Group. The CLI asks the
signed helper for this preference at startup. Reading it does not open
the Keychain or grant access. A missing preference or an older app without
this setting keeps the standalone default. If the preference is unreadable
or the selected identity is unavailable, the command reports an error.

Turn off **Use the app’s peers and keys by default** to use the CLI’s own
peers and keys for new commands. Access stays on, so `qcat --app peer list`
still lists the app’s peers. Changing the default leaves running connections
alone. You can also override the setting.

- Use `qcat --app` or `qcat --app=false` for one command.
- Set `QCAT_USE_APP=1` or `QCAT_USE_APP=0` for commands launched by a shell
  or a program such as `mosh-qcat`. Explicit flags take precedence.
- `--config DIR` always selects a standalone store. A custom
  `QCAT_CONFIG_DIR` or `XDG_CONFIG_HOME` also selects standalone unless you
  explicitly request app access with `--app` or `QCAT_USE_APP=1`.

Manage the shared server list in QuantumCat. The CLI reads the current
pairings and asks the signed app to authenticate to a paired server.
The Secure Enclave key reference stays in the app’s Keychain. Use
`--app=false` to change standalone pairings or initialize a standalone
identity. `qcat serve` ignores the saved client preference and uses the
standalone store. The app's paired servers never become inbound authorizations.

Each CLI client opens its own tunnel. Turning off **Allow qcat CLI access**
revokes the grant and resets the default to standalone. Shared CLI clients
stop at their next trust check, normally within one second. Removing the
Mac identity also stops these clients. A failed helper can restart only
with the same public key and a current access grant.

Use `qcat --app status` to see shared CLI sessions and `qcat --app down mini`
to stop only the shared CLI sessions for mini. Use `qcat --app=false status`
and `qcat --app=false down mini` for standalone sessions. This works even
when both stores use the same server name. Neither command controls the
Mac VPN.

## Rename or remove a server on this Mac

Select the server in the sidebar. Under **Pairing**, choose **Rename Locally**.
For example, `desk` gives this Mac the hostname `desk.qcat.internal` and
lets you use `desk` with `qcat --app`. The public server name and iCloud
copy stay unchanged. Clear the field and save to use the public name again.

Shared CLI sessions using the old name can stop on their next pairing check.
Reconnect with the new name. A descriptor exported with
`qcat --app peer show desk` contains the local name.

**Remove Server** forgets the Mac pairing and leaves the iCloud copy and
server authorization in place.

An inactive server outside the saved VPN list can be renamed or removed
while others stay connected. For a server in the saved list, turn off VPN
On Demand and disconnect the VPN before changing its hostname or removing
it. You can enable On Demand again afterward.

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
The shared [packet provider](../ios/README.md) can renew over a direct tunnel
through the paired server's SOCKS5 listener on TCP port 1. Its native socket
requires the VPN interface. DERP remains available for recovery.

The Mac app and its packet extension use an App Group for paired server
files and a shared Keychain for the Secure Enclave key reference. The CLI
normally keeps its own identity and peers in `~/.config/qcat`. With separate
identities each client can be revoked independently. [`qcat status`](../README.md#status-and-shutdown)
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
The native renewal stream test uses IPv6 loopback. The opt-in
[signed Mac regression](../docs/direct-rekey.md#signed-mac-regression)
checks automatic renewal, DERP fallback and relay loss on a real packet
tunnel. It temporarily replaces the installed app and interrupts the VPN.
Also check renewal after disconnecting and reconnecting one peer in a
multi-server tunnel.

On **This Mac** and on a server page, hide and show the sidebar with the
toolbar button and Control-Command-S. The button should stay beside the title
throughout the animation, with no overflow chevrons at the right edge.
Check that the selected page and the sidebar width are preserved.

For an end-to-end check on a signed Mac, start disconnected with On Demand
enabled. Open an unrelated website and confirm the VPN stays idle. Then open
a known web service on the copied hostname in Safari. Confirm the VPN connects.
Once connected, use `dscacheutil -q host -a name mini.qcat.internal` with
the actual hostname to compare the returned IPv6 address with the server pane.
Check `scutil --dns` for only the expected supplemental domains. Turn off
On Demand, disconnect, and confirm a new connection by name leaves the VPN idle.
