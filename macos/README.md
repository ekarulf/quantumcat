# QuantumCat for macOS

Use a paired server by name from other apps. With **VPN On Demand** enabled,
opening `ssh user@mini.qcat.internal` can start the VPN and connect to the
SSH service published by `mini`. The Mac app uses the same protocol as the
CLI and iOS app, with its own Secure Enclave identity and pairing store.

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

## Use VPN On Demand

Check the servers to include, then turn on **VPN On Demand** and approve the
macOS VPN configuration prompt. Enabling another VPN can interrupt an
existing VPN. Saving the rules does not manually start a connection. You
can also use **Connect** whenever you want to start the tunnel yourself.

- Use the copied name with an app that uses macOS name resolution. Plain IP
  addresses, custom DNS clients and cached results can bypass the trigger.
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
- Turn off **VPN On Demand** before **Disconnect** to prevent a background
  lookup from reconnecting. To change the selection, do both first. To revoke
  the Mac, remove its alias on the server with `qcat peer remove mac`.

## Verify

After building the bridge, run `./macos/Tests/run.sh`. This tests the real
Network Extension rule objects and DNS packets in memory without saving VPN
settings. Run `./ios/Tests/run-bridge.sh --enclave` for the shared hardware
identity, authenticated sessions, and renewal against temporary local servers.

For an end-to-end check on a signed Mac, start disconnected with On Demand
enabled. Look up an unrelated name and confirm the VPN stays idle. Then run
`dscacheutil -q host -a name mini.qcat.internal` with the actual copied name.
Confirm the VPN connects and the returned IPv6 address matches the server
pane. Try a published port from a second app. Check `scutil --dns` for only
the expected supplemental domains. Turn off On Demand, disconnect, and
confirm another lookup does not reconnect.
