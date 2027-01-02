# QuantumCat for Android

This private Chromebook pilot supplies a single IPv4 web proxy over an Android VPN. Chrome and other applications that use the configured proxy can request HTTP pages or HTTPS CONNECT tunnels. The VPN routes only `198.18.47.50/32` with local address `198.18.47.49/32`. By default it sends each connection to port 4750 on an authenticated qcat server. The optional device policy below permits direct web connections from the Chromebook. See [the pilot guide](PILOT.md) for deployment and limits.

**Trust boundary.** The app connects only to server port 4750. A pairing on a shared qcat server authorizes its entire service list. Verify all public descriptors before provisioning. The app generates its own ML-DSA identity, wraps the seed with an Android Keystore AES-GCM key and keeps the encrypted record in no-backup storage. Signing runs in Go with a decrypted key in process memory. Reinstalling or clearing data requires a new pairing. Revoke a lost or replaced device on every server.

## Pair with a discovery link

For local setup, disconnect and choose **Import server link**. Paste the complete link from a trusted server operator and choose **Look up**. A successful import adds one server to the local list, up to four, and leaves other saved entries intact.

**Private invitation.** Use a complete `qcat pair` link, including `#pair=`, received over a trusted, private channel. The invitation works for one request during a two-minute window. Choose **Request pairing**. QuantumCat verifies the signed registration and requests access with this device’s public identity and the name `Chromebook`.

Keep the app in the foreground and compare all six digits with the server operator. Cancel if the codes differ. If they match, tap **Codes match** on the Chromebook. The operator names the device and enters `y` on the server if they trust it. Either side can confirm first. Both confirmations are required to grant access to all published services.

QuantumCat verifies the signed approval for this request and saves the server automatically. Connecting is a separate step. Cancelling or leaving the app stops the local wait.

After both sides confirm, the server may have granted access even if the reply is lost or the app can’t save the server. Before retrying, ask the operator to check the server’s peer list with `qcat --app=false peer list` in the server’s configuration. To revoke access, the operator can run `qcat --app=false peer remove ALIAS` with the name they chose for this device. Each retry needs a new invitation.

**Public link.** For links without `#pair=`, **Look up** sends the public server ID to `discover.qcat.dev` and verifies the signed registration and relay route. Compare every full server ID with the operator’s copy over a separate trusted channel before choosing **IDs match · Save**. Use the same check for public file imports. To authorize this Chromebook separately, choose **Save public file** and give it to the server operator.

To share a saved server, choose **Show server QR**, select the server and press **Verify and show**. QuantumCat checks the current registration against the saved identity and transport keys before displaying the code. Scan the code with a compatible client or use **Copy link**. The server needs to be running with `--discover` on the default discovery service.

These actions leave the Chromebook’s own identity private and remain hidden when the administrator manages the server list. Discovery runs only at your request. Continue using files for private discovery domains, offline enrollment or replacement of an existing pin.

New link and invitation pairings save the server keys and relay addresses. When you connect, QuantumCat checks a relay map that's at least an hour old with `qcat.dev` or `tailcat.dev`. The provider sees your IP address. The check omits the server ID and skips the discovery directory. If the check fails, QuantumCat tries saved relays. The pinned keys stay the same. File imports and managed settings leave this refresh off.

Update all clients that read a shared server list before adding descriptors with the new `Relay` field. Older releases can reject the entire list.

## Prefer a home server

The optional managed app restriction `home` is a JSON **string**. Its object contains `server`, a verified public server export, and `lanAddress`, its exact private IPv4 address. Keep one to three other peers in the original `servers` list. Never put the home peer in both lists. An earlier app ignores the extra field, so it continues using the ordinary peers.

```sh
jq -cn --slurpfile regular servers.json --slurpfile local home.qpeer --arg lan "$LAN_IPV4" \
  '{servers: ($regular[0] | tojson), home: ({server: $local[0], lanAddress: $lan} | tojson)}'
```

The client authenticates the pinned home peer and watches its direct transport address. Discovery and authentication may use a relay from anywhere. Only a direct match to the configured LAN address puts the home server first for new proxy connections. **Home preferred** indicates eligibility. The count excludes home while it is unavailable. The other peers keep their original order.

Without a direct grant, the app checks the path before and after dialing and polls every two seconds. It closes active home streams on observed loss. Google Admin controls which Chrome requests use the proxy.

## Direct browsing on an approved device

Keep `servers` and `home` unchanged. Use one of the following device settings. Both are managed strings. Leave both empty to keep every connection on the proxy.

* `directDevices` in 0.1.3 is a JSON array encoded as a string with 1 to 64 distinct, full Chromebook qpeer IDs. Version 0.1.2 ignores this new field and retains proxy routing when `directFor` is absent.
* `directFor` supports the original 0.1.2 format with a single full Chromebook qpeer ID. Combining the two formats, a wildcard, a duplicate, a malformed ID or an empty array invalidates the configuration.

The native client derives the ID from its signing key. Only a listed device may use the following exceptions.

* Home requires the pinned server at its configured private address, an encrypted data-plane probe and a discovery reply for that node and UDP endpoint. A relay or a cached address alone cannot open the route. Challenges run on each new request and every second. Failed checks close direct streams. A separate two-second expiry limits stale evidence if the monitor stalls. This proves reachability and cannot exclude deliberate packet forwarding to the real peer.
* `directWifi` is an optional JSON array encoded as a string, such as `["Office","Private hotspot"]`. Each exact name allows direct access independently of the home peer. **A copied network name qualifies.** Omit this key to require the home peer. The app compares only a validated, active, bound Wi-Fi network. It requests precise location while in use for Wi-Fi recognition only after the user opts in. No coordinates, Wi-Fi history or destination logs are collected. A hidden name, missing permission or uncertain network gives no name-based grant.

**Automatic startup.** Leave both Google Admin’s **Always on VPN** and [Android’s Always-on VPN](https://support.google.com/chromebook/answer/1282338?hl=en) off for this pilot. Neither setting passed the Chromebook browsing test with 0.1.3. The only VPN route is the web proxy. Under strict blocking, apps attempting ordinary connections outside this route can fail even while the proxy works. The physical Chromebook also had a browsing failure with Android's **Block connections without VPN** off.

Version 0.1.4 added a managed boolean `connectOnBoot`, default `false`. The Chromebook pilot passed on home Wi-Fi but lost browsing after a restart on a phone hotspot. Keep this setting off outside a supervised test. With it enabled, manually connect once and wait for a working connection. After the next Android boot and unlock, the app can attempt a normal VPN start using the existing identity and VPN consent. Disconnect stays available. This is best effort. Android may start at a different time from ChromeOS sign-in, and a missing policy or permission at boot can require a manual connection. This setting does not require apps to use the proxy. See [the startup comparison](PILOT.md#test-startup-separately).

Android starts the service without location access. Home verification can run without it. For named networks, open QuantumCat, choose **Enable Wi-Fi recognition** and grant precise location while using the app. If prompted, tap the button again to enable checks for the running session. This refreshes proxy connections and keeps the VPN interface open. The user can skip this step. The app never requests background location.

Both modes keep the same Chrome proxy address. **Home · Direct** and **Trusted Wi-Fi · Direct** show which check succeeded. The counter measures successful direct TCP opens during that network session. The direct route supports public IPv4 destinations, HTTP on 80 and CONNECT on 443. It rejects private or special IPs, mixed DNS results, HTTP upgrades, chunked requests and nonstandard ports. HTTP uses one request per connection with 32 KiB headers and a 16 MiB upload limit. CONNECT passes TLS through unchanged.

Other connections use the regular Smokescreen servers in policy order. If neither is reachable, the local proxy closes the connection. The app never replays a partially handled request through another route. A handoff can interrupt sessions. A shared or forwarded network, delayed Android notifications, suspended timers and router hairpinning limit what can be inferred about physical location.

## Startup and network changes

In 0.1.6, **Automatic startup** shows the managed setting when the app has valid server settings. On a new device, complete a manual connection with the startup notice before testing a restart. The label reports the policy. It cannot confirm that Android delivered the boot event. Look for **Android startup** in the report after the test.

The VPN interface stays in place while the route changes. The old network stops being eligible immediately. QuantumCat starts a replacement after 250 ms without another change, with a one-second limit on this delay during a burst. Losing the network or encountering a captive portal cancels a pending start. A new local connection that arrives before any route is eligible can wait up to five seconds inside the existing 64-connection limit. Traffic on a ready route proceeds immediately. The wait never grants direct access, carries streams across route changes or replays a request. Disconnect cancels the wait.

During handoff, QuantumCat stops accepting traffic on the old route and allows up to 200 ms to deliver TCP close packets to the browser. It keeps the latest link properties for each physical network until that network disappears. A new VPN session waits for the previous session to release its network binding.

If a proxy dial fails before any browser data is read, QuantumCat checks again for servers that became ready during the attempt. Each configured server gets at most one attempt per connection. Once a server accepts, it has 30 seconds to return the first complete HTTP response headers. This releases stalled connections without limiting the lifetime of an established tunnel.

## Connection diagnostics

Open **Connection diagnostics** after a failed page load. **Copy report** copies the current and most recent previous route to the system clipboard. After a disconnect the last report stays in memory until another start or process exit. A network change or session restart starts a new set of counts. The app does not upload the report, write it to disk or include website names, credentials, Wi-Fi names, public keys, raw packets or error messages.

Choose **View event log** to see the latest 200 events in order, timed from the start of the VPN run. The log spans network changes, route retries and disconnection. Use **Refresh** to update the displayed snapshot. **Copy report** in the log copies that snapshot with its counters. From the main diagnostics screen it takes a fresh snapshot. Copy promptly after a failure because heavy traffic can replace older events.

Look for network validation, binding and the app’s default network and proxy before the first server attempt. An app seeing its own proxy is a clue to check routing, not proof of a loop. Follow a numbered stream from local acceptance to the selected server, the port 4750 open, first write and first reply. Stream numbers are local to each VPN run. Server numbers refer to the managed list in order, with the home server labeled separately.

Compare the same route number before and after a fresh page load. Counts include all apps using the VPN. A TCP connection can carry several HTTP requests and a SYN can be retransmitted. Do not attribute a previous response code to a specific page.

| Observation | What to check |
| --- | --- |
| No new packets or SYNs | Verify Chrome selected the proxy and that the traffic was on a new TCP connection. A different app, a cached page or an existing stream can skew counts. |
| SYNs increase without accepts | Check the VPN return path, oversized packets and TCP handshake. |
| Route wait shows queued and resumed | Early connections waited for an eligible path. Compare the opens and replies to see how far they got. |
| Route wait shows timed out | No eligible path appeared within five seconds. Compare server ping, data probe and recovery phases. A route change cancels waits separately. |
| Port 4750 attempts increase without opens | The qcat peer may be ready while TCP to its published proxy fails. Check timeouts, service access and reachability. |
| Opened but no streams sent | A TCP connection opened but no request bytes were written upstream. |
| Sent without replies | No bytes came back through the local connection. Check the server separately. |
| HTTP status available | The first HTTP/1.x reply on a stream was observed. A successful CONNECT only opens a tunnel. TLS and page loading can still fail. |
| Proxy bytes stop increasing | Check which direction stopped first in the event log. Sent counts bytes forwarded to a proxy and received counts bytes written back to the local connection, including CONNECT and the proxy reply. Direct connections and explicit checks are excluded. |
| Active streams remain | One or both directions were still copying at sample time. After disconnect, the route summary shows the sample just before shutdown. The log includes any later cancellations. |

Version 0.1.7 logs interface, address and route changes separately without recording the values. For each forwarded proxy stream, **First direction stopped** identifies the first copy to finish. **Closed** shows the reasons in order and both final byte counts. EOF means that direction finished reading. A route cancellation can interrupt a healthy connection. Neither event proves whether a page loaded. Direct browsing has a separate connection count.

The network fields describe **QuantumCat's** Android view. “Selected” means the physical network chosen for the session. The app requests VPN exclusion and routes only the local proxy address. An app default or binding of VPN, or an app proxy of QuantumCat, warrants investigation. These settings alone cannot establish a routing loop. A missing binding can be intentional on proxy-only routes.

**Check HTTPS** is optional. A tap starts parallel tests through port 4750 of each ready remote qcat server with a shared ten-second deadline. The app sends CONNECT for `example.org:443`, verifies TLS for that name and requests `/` over the same stream. It reads up to 64 KiB of page content and discards it. There are no cookies, credentials, redirects or direct retries. Server operators can see the test destination. The test skips the browser and the local VPN listener and leaves ordinary stream counts unchanged.

The result uses the server list order, starting at 1 and excluding home. **HTTP 403** indicates a proxy refusal. **TLS certificate failed** means the peer certificate could not be verified. **HTTPS 200 (N B)** means that the app received the response and read N body bytes. Compare that result with a fresh Chrome request to a different example site on the same route. If the app succeeds while Chrome hangs, check whether Chrome opens a new local stream, whether bytes continue in both directions and whether a route change closes the stream.

## Build

Use the Go version in the repository's go.mod, Java 21, Gradle 9.1, Android SDK 36, build tools 35.0.0 and NDK 28.2.13676358 on macOS or Linux. Set ANDROID_HOME to the SDK directory. The Gradle pre-build phase runs build-native.sh for arm64-v8a and x86_64.

```sh
cd android
gradle :app:assembleDebug :app:assembleDebugAndroidTest :app:assembleRelease :app:bundleRelease :app:lint
```

Debug builds use a separate application ID. Release outputs are unsigned in `app/build/outputs`. Sign the APK with Android build tools apksigner, or the bundle with jarsigner. Preserve the signing key outside the project and increment versionCode before each update. The manifest scopes a lint exception to the prepared VPN service because [Android recognizes VPNs as systemExempted](https://developer.android.com/develop/background-work/services/fgs/service-types#system-exempted) independently of alarm privileges.

## Test

From the repository root, use local test relays and no physical VPN.

```sh
go test -race -timeout=5m ./internal/chromeproxy ./cmd/qcat-android ./internal/mobile ./internal/transport
go vet ./cmd/qcat-android ./internal/chromeproxy
```

For the optional emulator test, first install the debug and androidTest APKs on a disposable emulator. Select it with ANDROID_SERIAL. The discovery check exercises link and invitation parsing, cancellation and rejection of invalid IDs without going online. The identity check exercises the real Keystore and writes a public descriptor under files. Only the test APK contains this runner.

```sh
pkg=dev.qcat.smokescreen.pilot.debug
runner="$pkg.test/com.quantumcat.smokescreen.PilotCheck"
adb shell am instrument -w -e check discovery "$runner"
adb shell am instrument -w -e check identity "$runner"
adb exec-out run-as "$pkg" cat files/emulator.qpeer > emulator.qpeer
```

Approve only a verified temporary public identity on the intended test servers. Use the debug app's VPN permission prompt on the emulator first. Copy a JSON array of approved public server exports and run the test. Android may take up to 60 seconds to authenticate. The test holds the VPN for up to three minutes after authentication, or until files/finish-test appears. Send both HTTP and certificate-verified HTTPS requests through the proxy from a different Android app during that window.

```sh
adb shell -T "run-as $pkg sh -c 'cat > files/pilot.json'" < servers.json
adb shell am instrument -w -e check vpn "$runner"
```

For a configuration-only test, put two to four public descriptors in the test array with the home server last and run `adb shell am instrument -w -e check policy "$runner"`. This checks both policy formats, device grants, exact name handling and invalid input without opening a VPN. To check a staged app policy with two approved devices, two regular servers, a home server and two Wi-Fi names, copy its JSON object of strings to `files/shared.json` in the debug app and run the same command with `-e check shared`. On an emulator with validated Wi-Fi, `adb shell am instrument -w -e check wifiBridge "$runner"` checks the native callback, shared grants, exclusion and revocation with disposable keys, a local socket pair and a synthetic approval.

Revoke the temporary identity after the check. Verify new proxy connections fail when every peer is unavailable. Android test results cannot establish ChromeOS policy behavior.

The optional `-e check portal` mode waits for a detected captive portal and then a new connection attempt on validated Wi-Fi. Use only an isolated emulator network. `python3 android/notices.py` from the project root generates the bundled third-party notices for both ABIs using the cached Go modules. Refresh them after dependency updates.
