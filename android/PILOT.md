# Smokescreen pilot on one managed Chromebook

Test Chrome HTTP and HTTPS on a controlled Wi-Fi network first, then on the permitted school network. Keep the existing school filtering in place. The first test uses manual installation without a Wi-Fi change. Evaluate the single-network policy only after verifying the browser path. Android apps and Linux programs may ignore the proxy.

## 1. Prepare a safe test account

Use a dedicated test account in its own organizational unit (OU) on one Chromebook. User policies follow that account. Record inherited settings. Keep an admin account and recovery network outside the pilot.

Confirm the Chromebook supports Android apps. Check [Android Enterprise setup and Play terms](https://support.google.com/chrome/a/answer/7131624?hl=en) in Google Admin. For the pilot OU, verify **Devices → Chrome → Apps & extensions → User app settings → Additional app settings → Android apps on Chrome Devices**. Retain the app allowlist.

Use managed Play for this test. [ADB sideloading is normally blocked on managed devices](https://support.google.com/chrome/a/answer/1375678?hl=en). [USB debugging can require a device reset](https://chromeos.dev/en/android-environment/deploying-apps). Keep enrollment, Developer Mode and debugging settings unchanged.

## 2. Install privately

1. Check [Play Console organization account requirements](https://support.google.com/googleplay/android-developer/answer/13634885?hl=en) and [VPN service declarations and disclosures](https://support.google.com/googleplay/android-developer/answer/12564964?hl=en). Google separately [exempts eligible Android Enterprise private installations from developer verification](https://support.google.com/googleplay/work/answer/17266330?hl=en). Confirm eligibility.
2. Check the app allowlist first. [Private publication](https://support.google.com/googleplay/work/answer/9495634?hl=en) makes an app available for distribution across the organization. With administrator approval, publish a release-signed build through [Managed Play → Private apps](https://support.google.com/googleplay/work/answer/9146439?hl=en) if available, or restrict it to the organization's ID in Play Console. Keep the signing key for updates. A private package cannot go public under the same ID.
3. In **Devices → Chrome → Apps & extensions → Users & browsers**, select just the pilot OU. Choose **Add from Google Play**, find `pname:dev.qcat.smokescreen.pilot`, set **Allow install** and save. If the user shares an OU, select a one-member configuration group instead. Keep the previous installation policy everywhere else. Confirm the app launches before changing network policy.

## 3. Pair the Chromebook

Export the app's public descriptor via the file picker as `chromebook.qpeer`. Transfer it over an authenticated channel. Compare its entire `PeerID` with the Chromebook display. Never transfer a private key or identity file.

Reuse existing approved qcat servers that already publish Smokescreen on port 4750 if the administrator accepts the other services authorized by the same pairing. The relay registry approves servers only. Pair the Chromebook public descriptor with each server separately. Use a unique alias per device, the correct config directory and the service's existing trusted ownership and permissions. Keep the existing user and server identities unchanged. Verify the pairing from the service account after reload.

Paste this command's output into the [app's Managed configuration](https://support.google.com/chrome/a/answer/7131624?hl=en). The `servers` field is a **string** containing an array of one to four public `serve` exports. For failover, add verified files with identical filtering in priority order.

```sh
jq -cs '{servers: tojson}' first.qpeer second.qpeer
```

Confirm the app shows the expected managed server IDs. Check for address conflicts with `198.18.47.49/32` (client) and `198.18.47.50/32` (proxy). Start the VPN, review the consent prompt and verify a server connects.

## 4. Test a device-specific direct grant

Record the verified Chromebook ID, the preferred home server and its private LAN address. Read [direct browsing](README.md#direct-browsing-on-an-approved-device) first. For an isolated pilot, [create a one-member configuration group](https://support.google.com/chrome/a/answer/13264197?hl=en) and verify its direct and indirect members. A Chrome user policy follows that user to supported browsers, even where the app is absent. Keep an administrative recovery session outside the group.

For version 0.1.2, copy the existing managed configuration into the group and set `directFor` to the full device ID. From 0.1.3, multiple paired Chromebooks can share one organizational unit policy. Use `directDevices` for the full verified ID list and clear `directFor`. Leave `directWifi` empty unless the administrator knowingly trusts exact network names alone. A group entry can replace inherited configuration, so keep the existing installation policy and server definitions. Never clear app storage to update it.

Upgrade both devices in place before retiring a pilot override. Apply the shared app configuration to the intended organizational unit, verify it, then unset only the pilot's app override. Confirm both devices inherit the same app settings. Each installation still requires its own server pairing. Removing a device ID from the list revokes the direct exceptions when the new policy takes effect. Remove its pairing on each server separately when retiring a Chromebook.

Keep Google Admin's **Always on VPN** off for the initial trial. This VPN carries traffic only to the proxy. A **Home · Direct** status proves that the home peer is reachable, but Chrome may still be unable to browse. [ChromeOS can block navigation while a required VPN is disconnected](https://support.google.com/chrome/a/answer/2657289?hl=en) even if manual disconnection is permitted. Browser proxy enforcement and captive portal exceptions are independent settings.

### Test startup separately

First verify **Automatic startup · Off** and an ordinary connection on the target network. Use a temporary single-account app assignment for the trial and confirm **Automatic startup · On** after refreshing policies. Complete one manual connection, disconnect and restart the device on that same network. Confirm the Wi-Fi name at sign-in and again afterward. A switch back to the home network changes what the test measures.

Before opening QuantumCat, try a fresh page at `https://example.com/`. Then confirm **Android startup** in **Connection diagnostics**. In 0.1.7, tap **Check HTTPS** while connected. Allow ten seconds for the independent example.org checks. Compare the results with the [proxy byte counts and stream close reasons](README.md#connection-diagnostics). Copy the report promptly. If browsing fails, disconnect to restore access. You can copy the last report after disconnecting and before reconnecting. Restore the original assignment and verify **Automatic startup · Off**.

Keep [Android's two independent VPN controls](https://support.google.com/chromebook/answer/1282338?hl=en) off on managed Chromebooks for 0.1.3. A test with **Always-on VPN** on and **Block connections without VPN** off passed on an Android emulator but failed on a physical Chromebook. Check manual mode before testing any alternate startup implementation.

For an approved 0.1.4 trial on a single account, retain the full managed app configuration and turn on **Connect when Android starts** (`connectOnBoot` is a boolean). Leave both system Always-on settings off. Open QuantumCat, connect manually once and confirm the startup disclosure and a working connection. If the disclosure is missing, check the app version and app policy. Save work and sign out of ChromeOS, then sign in. Before opening QuantumCat, check the VPN indicator and load a fresh HTTPS site. Test again after sleep and on a separate reboot. If Android did not restart, the boot receiver may never have run. Check manual disconnect and normal web access with no mandatory proxy rule in place. To undo the pilot, restore the previous app configuration and disconnect any remaining manual session.

Before any trial, record the existing settings, save work and keep a separate administrator session available for recovery. Check actual HTTPS browsing at baseline, after sign-in and after sleep. Record ChromeOS's VPN indicator separately from the app status. Check for a fresh direct connection in the app and record any Chrome error before disconnecting.

To isolate a routing issue in an approved pilot, apply the rule below to only `https://example.com:443` and leave `https://example.org` unmatched. Compare both sites over fresh connections. A working matched site with a rising direct count and a failing unmatched site suggests a problem outside the proxy. Failure of both sites calls for checking the OS VPN state and browser error first. A count of zero alone cannot distinguish proxy selection from a failed lookup or TCP connection. Restore the original rule after the comparison.

If browsing fails, restore the previous VPN setting, remove trial rules and [reload policies](https://support.google.com/chrome/a/answer/9024365?hl=en) while Wi-Fi remains connected. Confirm normal HTTPS access returns. A manual disconnect may leave the managed browsing block in effect.

### Test proxy routing

In the group under **Users & browsers → Proxy Override Rules**, start with the HTTPS and HTTP forms of example.com and example.org, one matcher per line with explicit ports 443 and 80 respectively. Use one proxy entry, `PROXY 198.18.47.50:4750`. Keep exclusions and DNS conditions empty. Explicitly check the configuration group on the Save screen. In Chrome, reload at `chrome://policy` and check that `ProxyOverrideRules` is valid. The [Chromium policy definition](https://chromium.googlesource.com/chromium/src/+/main/components/policy/resources/templates/policy_definitions/Proxy/ProxyOverrideRules.yaml) describes the matching order and supported versions.

1. On authenticated home Wi-Fi, open a fresh test connection. Check for a direct count increase and no corresponding proxy decision. Repeat on each separately trusted network, checking the displayed reason.
2. On an unlisted hotspot, use a new browser connection. Verify the destination on one of the filtered proxies. Interrupt the VPN and check that a fresh request to the other example host fails. Restore the VPN and check for recovery. Confirm that [Chrome management traffic](https://support.google.com/chrome/a/answer/6334001?hl=en) still works during the interruption.
3. Verify handoff back to the trusted path. Remove the test override and confirm the group shows no configured value. Do this even if the test is incomplete.
4. Only after approval, replace the test destinations with `http://*` and `https://*`. Check management reachability again, then repeat sign-in, wake, office and hotspot trials. The device needs a working path for policy retrieval. Keep the rollback session open. Avoid any DIRECT fallback. Keep the existing school controls intact.

Browser overrides cover matching Chrome requests. Native apps, Linux, raw sockets and browser-local exceptions can be outside their scope. A disconnected Android VPN removes its route to the proxy address. Check for unexpected physical-network routing and stop on a leak. Force-installing the app alone does not enforce a proxy or start a VPN.

## 5. Alternative single-network trial

The Android VPN advertises a proxy on all networks while running. [Chromium currently converts a manual Android VPN proxy to an HTTP rule](https://raw.githubusercontent.com/chromium/chromium/main/chromeos/ash/experiences/arc/net/arc_net_host_impl.cc#L1048). HTTPS needs its own verification. A connected indicator means qcat peers authenticated. Verify Smokescreen decisions independently. A live qcat host can accept a stream while its local Smokescreen process is unavailable. The app never retries a request after handing the stream to that host.

For a later limited trial on a controlled network, use the following settings after administrator approval.

In [Devices → Networks](https://support.google.com/chrome/a/answer/2634553?hl=en), select the pilot user OU and ChromeOS Wi-Fi profile. Preserve authentication and certificates. Choose **Manual proxy configuration**. Set HTTP and HTTPS to **198.18.47.50** on **4750** without broad exceptions or direct fallback.

Check [higher-priority proxy policies](https://support.google.com/chrome/a/answer/14113552?hl=en) at `chrome://policy`. Leave [Always on VPN](https://support.google.com/chrome/a/answer/10038919?hl=en) off for this single-network trial. The Wi-Fi policy does not start the app. A VPN can [supply its own proxy settings to ChromeOS](https://raw.githubusercontent.com/chromium/chromium/main/chromeos/ash/experiences/arc/net/arc_net_host_impl.cc#L758). Check the actual route with the VPN both on and off.

Use the Chromebook's network sign-in prompt for hotspot login. Under **Devices → Chrome → Settings → Users & browsers → Network → Ignore proxy on captive portals**, [Google offers two behaviors](https://support.google.com/chrome/a/answer/2657289?hl=en).

- **Keep policies for captive portal pages** opens a regular tab with user restrictions applied. Try this first. A network that requires login before qcat can connect may prevent the page from loading.
- **Ignore policies for captive portal pages** opens a separate sign-in window without **any current-user policies or restrictions**. This exception extends beyond the proxy and follows the user across networks. Only try it with explicit admin approval on the isolated pilot account. Close the window after login. Stop the trial if it permits general browsing or defeats existing controls.

## 6. Verify and roll back

Use fresh test URLs and compare the destination's observed source with the corresponding Smokescreen decisions. Avoid recording unrelated browsing. A VPN icon alone cannot establish enforcement.

- On sign-in, wake and VPN reconnect, check that ordinary browsing on the managed network stays blocked until ready. Confirm HTTP and HTTPS go through Smokescreen and denied pages remain denied. Recheck after the VPN becomes the active network.
- Test an expired portal session. Confirm the ChromeOS prompt works, ordinary tabs stay restricted during login and Smokescreen resumes after login.
- Stop the proxy, then separately disconnect the VPN. Confirm no direct request reaches the destination and no requests to the virtual proxy escape onto the physical network. Check recovery, admin policy refresh and school resources.
- Switch networks with an open tab. Verify the expected route on each network, including after sleep. Other networks have no Wi-Fi enforcement in this trial.

**Stop on any leak.** Restore the previous Wi-Fi and portal settings from the separate admin account. Verify policy refresh and connectivity before removing the pilot app. Retire only the pilot alias on each participating server. Verify the device is absent from its peer list. Removing managed configuration leaves a previously managed device locked until provisioning resumes.
