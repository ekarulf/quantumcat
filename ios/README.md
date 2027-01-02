# QuantumCat for iPhone and iPad

The SwiftUI app connects to several servers at once through one split-tunnel
VPN. Each server has a distinct private IPv6 address. Other apps can use a
published TCP or UDP port, or SOCKS5 on TCP port 1 of that address. QuantumCat
can stay in the background. With [VPN On Demand](#vpn-on-demand) enabled,
using a paired hostname can start the VPN from another app.

This prototype targets iOS 26+ on arm64. The protocol is experimental. Use
test services and keep SSH host verification or application TLS enabled.
Any app on the device can attempt to reach the published services while the
VPN is active. Keep the server’s allowlist small.

## Build

Use a Mac with Xcode 26 or newer, the matching iOS SDK, and Go 1.27.5 or
newer on PATH. Run these commands at the repository root.

```sh
./ios/build-bridge.sh iphoneos
./ios/build-bridge.sh iphonesimulator   # Apple Silicon Simulator
open ios/QuantumCat.xcodeproj
```

The scripts produce separate static archives under
`ios/Build/<sdk>/arm64/`. Rebuild the relevant archive after Go changes.
Select the **QuantumCat** scheme in Xcode. Debug supports Simulator setup
and file-based test identities. Use a physical phone to test system routing.

For a signed device build, [sign in to Xcode](https://developer.apple.com/documentation/xcode/running-your-app-in-simulator-or-on-a-device)
and select a development team that can provision Network Extensions and App
Groups. Set the team and a unique base ID in the ignored file
`ios/Config/Local.xcconfig`. Replace both example values.

```xcconfig
DEVELOPMENT_TEAM = YOURTEAMID
QCAT_BUNDLE_ID = com.example.quantumcat
```

Check **Signing & Capabilities** for both targets. The app uses the base ID
and the extension appends `.PacketTunnel`. Both need the Packet Tunnel
Provider entitlement, App Group `group.<base ID>`, and Keychain access group
`$(AppIdentifierPrefix)<base ID>.shared`. The project supplies the entitlement
file. Check the provisioning profiles if either target cannot read the group.

Pair and unlock the phone, [enable Developer Mode](https://developer.apple.com/documentation/xcode/enabling-developer-mode-on-a-device)
for development installs, select the device in Xcode and run the scheme.

### Optional iCloud peer sync

After creating an identity, go to **iCloud → Sync Server List** on iOS or
**This Mac → iCloud → Sync Server List** on macOS. Turn it on separately in
each app using the same Apple Account. QuantumCat uploads public server
descriptors (name, ID, public key and network endpoint) for existing and
new pairings. Device keys, VPN configuration and CLI permissions stay local.

The list refreshes when the app becomes active, when pairings change and
every two minutes while active. Use **Refresh** to check immediately.
Choose **Review** to compare the full server ID over an independent channel
before pairing. The server must authorize each device’s own public identity.
See [Pair and connect](#pair-and-connect) for the steps.

- Removing a local pairing leaves its iCloud copy available for review.
  **Remove from iCloud** removes only the shared copy. Neither operation
  revokes a device on the server.
- Under **Paired on This Device**, choose **Details Differ** to compare two
  copies of the same server. **Use iCloud Copy** replaces the local details
  while keeping your pairing. **Use This Device’s Copy** replaces the shared
  copy. Use **Add to iCloud** to restore a missing shared copy.
- Disconnect the affected server before changing its local details. Changing
  a hostname in the saved VPN profile also requires turning off VPN On Demand
  and disconnecting the VPN. You can enable it again after the change.
- Turning sync off leaves existing copies in iCloud. Enabling it again
  offers all local pairings for upload again. After an account change,
  enable sync explicitly for the new account.

#### Build with CloudKit

For iOS and macOS, [configure CloudKit](https://developer.apple.com/documentation/xcode/configuring-icloud-services)
for both **app** IDs on the same team. Associate one shared iCloud container
with both IDs and refresh the apps’ provisioning profiles. Keep the packet
tunnel extensions on their existing profiles. Set the same container in
`ios/Config/Local.xcconfig` and `macos/Config/Local.xcconfig`, replacing the example.

```xcconfig
QCAT_ICLOUD_CONTAINER = iCloud.com.example.quantumcat
```

This setting selects `Config/QuantumCatCloud.entitlements` for the app and
sets its `QCatCloudContainer` Info.plist key. Leave it blank to build without
iCloud. In [CloudKit Console](https://icloud.developer.apple.com/), create the
`PeerCatalog` record type with a `catalog` field of type **Bytes** in the
development schema. The app reads a single record named `servers-v1` in the
default zone of the user’s private database. It needs no query indexes or
push subscriptions. Deploy the schema to production before distributing the
app through TestFlight or the App Store.

Use the same CloudKit environment on both devices. The encoded list has a
900 KiB limit. If an upload would exceed that limit, the existing list
remains available for review and removal.

## Pair and connect

### Request access with a private invitation

1. Choose **Create Secure Enclave identity** if needed. Keep the server
   running with `qcat serve --discover` and its usual service flags.
2. In a second terminal on the server, run `qcat pair`. Keep the resulting
   two-minute invitation private.
3. Choose **Scan QR code or paste link** on the phone or tablet. Tap
   **Scan QR code** to scan the invitation directly from the intended
   server terminal, or paste the entire link including `#pair=` from a
   trusted, private channel. Tap **Request pairing** to send your public
   identity and device type to the server in an encrypted request.
4. Compare all six digits on both screens. If they differ, tap **Cancel**
   or press Ctrl-C on the server. Run `qcat pair` again after a cancellation
   or timeout.
5. If the codes match and you trust the device, tap **Codes match** in
   the app. In the server terminal, name the device and enter `y`. Either
   side can confirm first. The server grants access to all published
   services only after both sides confirm.
6. QuantumCat verifies the server's signed approval for this request and
   saves the server automatically. Tap **Connect** when you're ready.

After approval, cancelling local setup leaves the server's grant in place.
To revoke access, run `qcat --app=false peer remove ALIAS` in the server's
configuration, replacing `ALIAS` with the local name you chose for the device.

### Exchange public files

1. On the phone, choose **Create Secure Enclave identity**. Use **Share public
   identity** to transfer `phone.qpeer` over a trusted channel. Compare its
   full `PeerID` with the phone before authorizing it on the server. Every
   device gets its own identity.
2. On the initialized server, use an unused alias. Adding a peer grants it
   access to the services published by that server.

   ```sh
   qcat peer add phone phone.qpeer
   ```

3. If the server is already running, reuse its current public descriptor.
   A computer already paired to it can export its copy with
   `qcat peer show ALIAS > server.qpeer`. For a **new** server, the following
   example publishes SSH and a loopback web service. Leave the process running.

   ```sh
   qcat serve --tcp 22=127.0.0.1:22 --tcp 18080=127.0.0.1:8080 --export server.qpeer
   ```

4. Import the public server file on the phone, paste its JSON or use a
   [pairing QR code](#pair-by-qr-code-or-link). Compare
   the **entire** server ID with `qcat identity show` on the server over an
   independent channel. Confirm the pairing and tap **Connect**. iOS asks
   permission to add the VPN configuration. This can affect another active VPN.
5. Tap the server name, then tap **Server hostname** or **Server IPv6 address**
   to copy it. Enter the copied host and the published port in your client app.
   The server controls which ports and targets are available.

| Client | Settings for the example |
| --- | --- |
| SSH app | Use the copied IPv6 host and port 22. Verify the SSH host key separately. |
| Safari | Open `http://[address]:18080/` with the copied IPv6 address between the brackets. |
| UDP app | Publish a UDP service, for example with `--udp 1053=127.0.0.1:53` for a test DNS server. Use the copied host and UDP port 1053. |
| SOCKS5 client | Use the copied IPv6 host, port 1, no proxy credentials, and proxy-side DNS. TCP CONNECT works for exact `--tcp` destinations and `--allow-target` entries. |

## Pair by QR code or link

For a two-minute invitation that also requests authorization, follow
[Request access with a private invitation](#request-access-with-a-private-invitation).

On the server, add `--qr` to `qcat serve` to publish a signed, expiring
registration and display its link in the terminal. Anyone with the link
can look up the server's public details while it keeps the registration
active. Leave the server running.

1. Choose **Scan QR code or paste link** under **Pair the server** or
   **Add server**. Tap **Scan QR code** on supported devices or paste the
   complete `https://discover.qcat.dev/peer/…` link. The camera reads
   the code locally.
2. Review the ID and tap **Check server**. This sends the server ID to
   the discovery service. QuantumCat verifies the signature and expiry
   and obtains the relay addresses from the provider's map.
3. Compare the entire ID with the server over a trusted channel, even if
   you scanned the public QR code. Confirm the pairing only if the IDs
   match. Each device needs its own server authorization.
   Use **Rename Locally** to choose a more memorable name.

For an existing pairing, open **Pairing details → Show server QR code**.
Choose **Check and show QR code** to verify that the registered server
still matches your saved keys. The app never publishes your pairings or
device identity to discovery. Use the file flow for offline pairing or
other discovery domains. Saved pairings keep working when a link expires.

New link and QR pairings save the server keys and relay addresses. When
you connect, QuantumCat checks a relay map that's at least an hour old
with `qcat.dev` or `tailcat.dev`. The provider sees your IP address.
The check omits the server ID and skips the discovery directory. If the
check fails, QuantumCat tries saved relays. The pinned keys stay the same.
Importing a file or pasting JSON leaves this refresh off.

If you sync servers through iCloud, update all devices that read the
shared list before saving a new link pairing. Older releases can reject
the list when they encounter the new `Relay` field.

## VPN On Demand

On Demand starts off. With the VPN disconnected, turn on **VPN On Demand**.
Review the names of all currently paired servers and tap **Enable**. If iOS
asks to add the VPN configuration, approve it to continue. This can affect
another VPN. Saving the rules does not initiate a manual connection.

Select a server such as `mini` and copy **Server hostname**. A compatible
app connecting to `mini.qcat.internal` can start the tunnel for **all servers
saved for On Demand**. An existing profile keeps its saved list. Pairing a
new server or connecting one manually leaves the automatic rules unchanged.
To refresh the list, turn off On Demand, disconnect all servers and enable
it again. Changing networks alone does not start the tunnel.
If another VPN disables the QuantumCat profile, the app shows **On Demand
paused**. Connecting manually resumes the saved rules while starting only
the servers you chose.

The app must [connect by name](https://developer.apple.com/documentation/technotes/tn3151-choosing-the-right-networking-api).
For example, `NWConnection` can pass the hostname to iOS. An SSH client that
first resolves the name, even with system DNS, and then opens a socket to
an IP address can miss the trigger. The same name can work in that client
once the tunnel is active.

If an app fails to wake the VPN, confirm the server says **On Demand**.
Try a connection from another app, such as opening a known web service
on that hostname in Safari. Check the server status in QuantumCat. If
Safari starts the VPN, retry the first app while connected. There is no
need to change your pairing or device identity.

- iOS [matches whole domain labels by suffix](https://developer.apple.com/documentation/networkextension/neevaluateconnectionrule).
  A subdomain can also wake the VPN. The tunnel responds with an IPv6 address
  only for an exact name after that peer authenticates and its route is ready.
- Names are lowercase, with hyphens and underscores normalized. If two saved
  names would match, the app adds an identity suffix to distinguish them.
  Copy the displayed name. The suffix stays with that pairing when you
  disconnect or remove the other server.
- **Disconnect All** stops the current tunnel. A background connection can
  start it again. To prevent this, turn off **VPN On Demand** first.
- Existing pairings remain valid. A profile saved by an older build can
  still connect by IPv6 from Settings. Connect once from QuantumCat or enable
  On Demand to save hostnames. Manual connections can use these names too.

### Opening an SSH client from Shortcuts

Sometimes the VPN starts but the original connection keeps waiting. To
open a fresh connection as soon as a particular server is reachable,
enable **VPN On Demand** in QuantumCat and create a two-action shortcut.

1. Add **Wait for QuantumCat Server** and choose a saved On Demand hostname.
2. In Prompt 3, use [**Connect to Server**](https://help.panic.com/prompt/prompt-shortcuts/)
   and choose the saved server with that hostname. Leave Prompt's separate
   [VPN On Demand option](https://help.panic.com/prompt/prompt-vpn-on-demand/)
   off. For WebSSH, use **Open URLs** with a
   [WebSSH link](https://webssh.net/documentation/guides/ssh-apple-shortcuts-iphone/)
   such as `webssh://user@mini.qcat.internal:22` instead.

The first action requires device authentication. It connects just the requested
server, adding it to a running VPN if needed, and waits up to 24 seconds.
It leaves other active servers connected. After the
tunnel reports the route ready, the action connects to the hostname on
QuantumCat's SOCKS5 port (TCP 1) and checks the paired IPv6 address. It
sends no proxy request and leaves the VPN connected. If the check fails,
the shortcut stops before opening the SSH client. Keep credentials and
SSH host verification in the client.

## Connect to several servers

1. Open **Add server** and [use a private invitation](#request-access-with-a-private-invitation)
   or [exchange public files](#exchange-public-files). Existing pairings
   remain available.
2. Tap a name and choose **Connect** in that server's details. Confirm its
   hostname. To add a second server, tap its name and repeat. **Connect All**
   connects the remaining servers. Starting the VPN from Settings uses the
   list last saved in the VPN profile.
3. Tap a name to see its details without changing the connection. Tap the
   address to copy it or expand **SOCKS5 proxy** or **Pairing details**.
   Two SSH servers can both use port 22 because their addresses differ.
   Short IDs distinguish matching names. Verify the full ID when importing
   public links, public QR codes or files.

**Disconnect** closes just the displayed server's session. The other servers
keep their routes and open connections. Disconnecting the last server or
tapping **Disconnect All** stops the VPN. If one server is unavailable, tap
**Connect** on that server to retry. If no requested pairing works, the VPN
does not start. A normal disconnect in Settings does not trigger an alert.

If a saved pairing is damaged, disconnect and confirm **Remove invalid
server file**. Once the remaining pairings load, QuantumCat updates its
inactive profiles for this device. Verify the server again to restore access.

Open a server’s **Pairing details** and tap **Rename Locally**. For example,
`desk` changes the name and hostname to `desk.qcat.internal` on this device.
The name stays local even when you choose **Use iCloud Copy**. Clear the
field and save to restore the server’s name.

Tap **Remove this server** in the same section to forget a pairing on this
device. The phone identity, other pairings and iCloud copy remain. To revoke
access, run `qcat peer remove phone` on that server, using the correct alias.

An inactive server outside the saved VPN list can be renamed or removed
while others stay connected. For a server in the saved list, turn off VPN
On Demand and disconnect the VPN before changing its hostname or removing
it. You can enable On Demand again afterward.

## Keys and traffic

- The app and provider use CryptoKit in process. The persistent ML-DSA-87
  signing key stays in the Secure Enclave. An opaque key reference is stored
  in the shared Keychain with `AfterFirstUnlockThisDeviceOnly`. Each exchange
  uses a fresh Secure Enclave ML-KEM-1024 key. Swift returns signatures and
  shared secrets to the Go transport. Session secrets live in process memory.
- **Use a test key file** is an explicit Debug-only option for disposable
  identities. The App Group file is owner-only, excluded from backup and
  protected until first unlock. Release omits file creation and loading.
  There is no automatic downgrade on a Keychain or hardware error. Use a
  separate bundle ID for file tests and pair the hardware identity separately.
- The extension authenticates each pinned peer and checks an encrypted probe
  before installing that server's IPv6 `/128` route. The provider adds one
  more `/128` for the private DNS responder. [Split DNS](https://developer.apple.com/documentation/networkextension/nednssettings/matchdomains)
  covers the selected hostnames. Default routes, search domains and other
  DNS lookups are unchanged. The phone has one local interface address. The bridge
  looks up the exact destination, translates the local address to the chosen
  session's wire address and adjusts checksums in both directions. Each session
  has independent keys, renewal, discovery, queues and UDP flow state. Duplicate
  identities and conflicting destination addresses are rejected. The bridge
  accepts IPv6 TCP, UDP and ICMPv6 echo with a 1280-byte MTU. It hands one
  packet at a time to WireGuard so outbound packets fit its small buffer pool.
  The receive buffer still fits large DERP handshakes. An isolated write failure
  drops one packet. Eight consecutive failures stop that peer. Relays can
  observe connection metadata.
- A ping app can check the round trip to a paired server's virtual IPv6
  address. Both QuantumCat and `qcat serve` need ICMPv6 echo support. The
  bridge allows Echo Requests with up to 1,232 bytes of data and one matching
  reply per request. It tracks the last 64 requests per session for up to a
  minute and rejects fragments and extension headers.
- Native UDP works with existing `qcat serve --udp` mappings. Apps can send
  **0–1,232 bytes** and receive **0–1,452 bytes** per datagram. The bridge
  reassembles replies into IPv6 packets of up to 1,500 bytes, so a 1,252-byte
  IPv4 Mosh reply fits without increasing the tunnel MTU. It checks UDP
  checksums and reply ports before delivery. Only flows opened
  from the phone can receive replies. The client tracks up to 128 flows with
  a two-minute idle timeout. Delivery is best effort. IP fragments, extension
  headers and SOCKS5 UDP ASSOCIATE are unsupported. UDP port 1 is independent
  of the reserved TCP proxy port.
- The provider waits up to 10 seconds for the initial physical interface
  before starting handshakes. A handoff restarts unfinished handshakes on
  the new interface. The initial connection window is bounded at 45 seconds.
  Connected sessions rebind their outer sockets and check encrypted
  reachability. A successful handoff keeps the existing lease.
  Failure prompts reauthentication and retry. If a connection starts or
  recovers on a relay, the phone advertises its direct endpoints immediately
  and probes the peer’s known addresses.
  The delay between attempts doubles from 1 second to 2, 4, 8, 16, 32,
  64 and 128 seconds. It then stays at 128 seconds while relayed. A new
  interface, gateway change or return from offline restarts the sequence.
  Duplicate path notifications leave the timer alone. Each successful
  30-second health check inspects the current path, even during backoff.
  Seeing Direct clears the timer. A later check that detects a silent return
  to a relay starts a fresh discovery attempt and retries one second later.
  The relay stays available when direct UDP is blocked. The app displays the network,
  transport path and, under **Tunnel details**, the signing key type and most
  recent renewal that passed the encrypted probe. The provider runs while
  the app is suspended. The normal renewal interval is 45 minutes.
- On a direct path the provider can renew through the paired server's SOCKS5
  listener. After installing the peer's host route and starting packet
  forwarding, it binds a native TCP socket to the VPN interface and connects
  to the paired IPv6 address on port 1. The OS assigns the source port just
  as it does for app connections. Go handles the SOCKS exchange and retries
  over DERP if the route, interface or service is unavailable.
- IPv4-only and localhost-only clients, inbound hosting on the phone and
  transparent redirection of arbitrary apps are outside this version.

## Inspect a tunnel

Select a connected server. **Tunnel activity** shows the send path, WireGuard
traffic totals, last handshake and last packet sent for that server's VPN
session. The app reads these counters every five seconds while active.
An idle session can retain its path. The last verified renewal under
**Tunnel details** records a separate lease check.

Expand **Transport details** to see exact byte counts, recent activity,
endpoints, home relays, the server's WireGuard public key and engine flags.
A home relay can appear even on a direct connection. These details stay
out of the Debug USB report. [`qcat status`](../README.md#status-and-shutdown)
reports the corresponding fields for CLI-managed sessions.

## Measure latency and packet loss

Select a connected server and tap **Start** in **Ping6**. The app sends one
ICMPv6 echo per second to the paired server through its encrypted tunnel.
The line shows round-trip time and the strip marks missing replies in orange.
Drag on the chart to read an individual sample. The window grows to two
minutes. **Stop** freezes the results. A new run, a server change or a
disconnect clears them. History stays in memory.

Average latency uses replies only. A ping that gets no reply within one
second counts as lost. Checks skipped during local interruptions don't count
as sent. Sampling pauses when the view disappears or the app becomes
inactive. A server without ICMPv6 echo support can show 100% loss even when
its published services work.

## Verification

```sh
go test -race ./...
go vet ./...
./ios/Tests/run-bridge.sh
./ios/Tests/run-bridge.sh --enclave  # supported Mac with macOS 26+
./macos/build-bridge.sh
./macos/Tests/run.sh                # shared rules, name migration and DNS packets
```

The macOS tests exercise two servers with local relays and fresh identities.
They check path changes, packet write failures, recovery from a missing pin,
saved selections, TCP echoes over renewal and isolation after unpairing.
The bridge suite exercises the native renewal socket on IPv6 loopback,
including missing and withdrawn routes. The Go tests check cancellation
and late callbacks. A signed extension is needed to verify that the socket
uses the VPN interface.
The bridge suite also uses an in-memory store to test two devices syncing
real server descriptors, conflicting changes, capacity limits, interrupted
sync and account changes without accessing iCloud.
The Go tests ping two servers over IPv6, run two TCP streams and reuse one
UDP socket across both servers on identical service ports. The tests leave
the user's qcat identity, Keychain and VPN preferences alone.

On a fresh Debug simulator run `IdentityTests` for enrollment. Separately,
run `ServerTests` on another fresh installation with two distinct public
descriptor JSON strings in the test environment variables `QCAT_TEST_PEER_1`
and `QCAT_TEST_PEER_2`. This UI test checks verification, focus after relaunch
and each server’s hostname, IPv6 address and SOCKS5 host. It verifies the
names in individual, Connect All and On Demand prompts and cancels each one.

On a signed phone, keep an SSH connection to one server open while connecting,
disconnecting and reconnecting the other. Send data on that same stream after
each change. Reverse the roles, including disconnecting the server that started
the VPN. Check same-port traffic and one unreachable server. Each active peer uses a separate
Go transport, so measure extension memory as the peer count increases.
Verify shared Keychain access from both processes, SSH
from another app, an allowed and denied SOCKS target, normal internet access,
and disconnect. Before relying on background operation, test Wi-Fi to cellular
handoff, relay fallback, renewal while locked for longer than an hour, server
revocation, memory pressure and battery use. Host tests cannot establish these
device behaviors.

To test renewal on a direct path, keep an app's SOCKS connection active on
the same peer while triggering the Debug renewal below. Check that a new
TCP SYN to the peer's port 1 reaches the tunnel, the renewal time advances
and the original connection still transfers data. Repeat with DERP blocked
after bootstrap. Disconnect during a pending dial and reconnect to check
that a late callback cannot affect the new session.

### Test from a second app on a real phone

The optional `LiveTunnelTests` run in a separate XCTest runner with its own
Keychain group and no VPN entitlement. They require a paired server that
publishes `--tcp 22=127.0.0.1:22`. In the QuantumCat scheme’s Test action,
set the runner environment variable `QCAT_TEST_SERVER` to the unbracketed
server IPv6 address. With the phone unlocked and the tunnel connected, run
`testPublishedSSH` and `testSOCKS5SSH`. Both expect the four-byte SSH
identification prefix. They send no SSH credentials. The proxy test first
negotiates SOCKS5 with the server on port 1 and requests `127.0.0.1:22`.
Without that variable both tests skip.

To repeat these checks without reinstalling the app or interrupting an
active VPN, use the script below after building the iPhone archive and
provisioning the scheme. It uses Xcode, Python 3.9+, the existing team
configuration and an unlocked phone with the VPN already connected.
Only the separate XCTest runner is installed and removed.

```sh
xcrun devicectl list devices
./ios/Tests/run-device.sh "$DEVICE_UDID" "$SERVER_IPV6"
```

For an optional **On Demand check**, start disconnected with VPN On Demand
enabled. Use the copied hostname and corresponding IPv6 address. The script
runs the hostname test first, verifies the resolved endpoint and checks the
SSH greeting before running the usual checks. The runner prints TCP state and
path changes. If the VPN starts but the first connection times out, run
the same command again while connected. This tests a fresh connection
over the existing tunnel. Success on retry alone does not establish that
the original connection survived startup.

```sh
QCAT_TEST_HOSTNAME=mini.qcat.internal ./ios/Tests/run-device.sh "$DEVICE_UDID" "$SERVER_IPV6"
```

For a **UDP echo check**, also set `QCAT_TEST_UDP_PORT` and
`QCAT_TEST_UDP_TOKEN` in the runner environment. On the paired server,
temporarily bind a loopback echo service to an unused published UDP target.
Use a random ASCII token of 16–32 bytes and reflect only datagrams beginning
with that token. Run `testPublishedUDP` to compare six exact echoes, including
an odd length, 1,056 and 1,057 bytes across the QUD1 boundary, 1,200 and 1,232
bytes. Stop the echo service after testing. No test needs an SSH password.

For a **short locked-device check**, launch the Debug app with
`--test-locked-renewal --usb-report`, connect, and lock the phone. The provider
schedules one additional renewal 60 seconds after the first healthy status
reply. Wait at least 75 seconds, unlock, then check **Tunnel details**. Its
renewal time should fall inside the locked interval. The optional
`--usb-report` flag writes network type, path, key mode, direct discovery
attempts, last verified renewal and outbound TCP SYN counts per server to
the app's protected `Documents/tunnel-report.json` while the app is active.
Each report includes the same tunnel-wide DNS counts for queries, answers,
rejections and write failures. The report omits hostnames, IP addresses,
peer IDs and packet contents. Neither flag is available in Release. This accelerated test does
not exercise the full one-hour lease.

### Optional USB pairing for a Debug build

To avoid copying files through another service, Xcode can stage the public
server descriptor with `devicectl`. Install the Debug app first. Replace the
device and bundle ID below, and use an existing public `server.qpeer`.

```sh
device="My iPhone"
app="com.example.quantumcat"
xcrun devicectl device copy to --device "$device" --domain-type appDataContainer \
  --domain-identifier "$app" --source server.qpeer --destination Documents/incoming.qpeer
xcrun devicectl device process launch --device "$device" --terminate-existing "$app" -- --usb-pairing
```

Create the phone identity in the app if needed. The app presents the usual
verification screen for the staged descriptor and writes its public identity
to its own Documents folder. While the phone is unlocked, retrieve that file.

```sh
xcrun devicectl device copy from --device "$device" --domain-type appDataContainer \
  --domain-identifier "$app" --source Documents/phone.qpeer --destination phone.qpeer
```

Verify both PeerIDs and follow the normal authorization and connection steps
above. The launch flag cannot create an identity, accept a server, authorize
a peer or start a VPN on its own. Release ignores the flag.
