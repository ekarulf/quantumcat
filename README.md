<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/logo-light.png">
    <img src="docs/logo-light.png" alt="QuantumCat" width="720">
  </picture>
</p>

**QuantumCat connects your laptop privately to another computer.** Pair it with
your home server, for example, and you can log in or use a service on that
server without opening a port on your router.

QuantumCat looks for a fast, direct connection between the two computers. When
the network blocks a direct connection, a relay carries the encrypted traffic.
To host a relay for your own servers, see [qrelay](cmd/qrelay/README.md).

QuantumCat uses modern post-quantum cryptography to verify both devices and
protect their connection. On supported Macs, the Secure Enclave lets the Mac
prove its identity without exposing its private identity key, even to QuantumCat.

> [!WARNING]
> QuantumCat is experimental. Its connection protocol needs independent security
> review before use with sensitive production traffic.

## Install

The [iPhone and iPad app](ios/README.md#vpn-on-demand) and
[macOS app](macos/README.md) can start a split VPN when a compatible app connects
by name to a selected server such as `mini.qcat.internal`. Each server has its own IPv6
address, published TCP and UDP ports, and SOCKS5 proxy. With the VPN connected,
use [`ping6`](macos/README.md#ping-a-paired-server) to check the round trip to
a paired server. Build these previews in Xcode. Homebrew installs the command-line tools.

With [iCloud peer sync](ios/README.md#optional-icloud-peer-sync) enabled, both
apps can find servers paired on your other devices. Review each server before
pairing and authorize each device separately. Private keys stay on the device.

On macOS, turn on [**This Mac → Allow qcat CLI access**](macos/README.md#share-the-mac-identity-with-the-cli)
in QuantumCat. This also turns on **Use the app’s peers and keys by default**
for `qcat` and `mosh-qcat`. Turn off just the second switch to keep using the
CLI’s own peers and keys by default. With access on, `qcat --app peer list`
always lists the app’s peers. The CLI and VPN run independent tunnels.

Homebrew provides `qcat` for Apple Silicon with macOS 26+ and for x86-64 or ARM64 Linux.

```sh
brew install ekarulf/tap/qcat
```

Windows x64 and FreeBSD amd64 users can install a release archive. Archives
are also available for macOS and Linux. Install the same version on both devices.

Homebrew and each archive include `qrelay` for operators who want to
[host their own relay](https://github.com/ekarulf/quantumcat/tree/main/cmd/qrelay).
Installation leaves the relay stopped and unconfigured.

<details>
<summary>Install from a release archive</summary>

Download your archive and the matching `SHA256SUMS` from [GitHub Releases](https://github.com/ekarulf/quantumcat/releases).

| Platform | Archive |
| --- | --- |
| Apple Silicon, macOS 26+ | `qcat-darwin-arm64.tar.gz` |
| Linux x86-64 | `qcat-linux-amd64.tar.gz` |
| Linux ARM64 | `qcat-linux-arm64.tar.gz` |
| FreeBSD amd64 | `qcat-freebsd-amd64.tar.gz` |
| Windows x64 | `qcat-windows-amd64.zip` |

**Windows.** In PowerShell, verify the ZIP and extract it to your user programs
directory. These commands add `qcat.exe` and `mosh-qcat.exe` to the current shell's path.

```powershell
$archive = 'qcat-windows-amd64.zip'
$hash = (Get-FileHash $archive -Algorithm SHA256).Hash
if ((Get-Content .\SHA256SUMS) -notcontains "$hash  $archive") { throw 'Checksum mismatch' }
Expand-Archive $archive "$env:LOCALAPPDATA\Programs" -Force
$env:Path = "$env:LOCALAPPDATA\Programs\qcat-windows-amd64;$env:Path"
qcat version
```

For future terminals, add `%LOCALAPPDATA%\Programs\qcat-windows-amd64` to your
user `Path`.

New Windows installations use `%USERPROFILE%\.config\qcat`. Upgrading an
existing installation keeps its identity and peers in place. See
[configuration directories](#configuration-directories) if you have used
more than one location.

**macOS, Linux, and FreeBSD.** In the download directory, use `shasum` to verify
the macOS archive.

```sh
archive=qcat-darwin-arm64.tar.gz
awk -v file="$archive" '$2 == file' SHA256SUMS | shasum -a 256 -c
```

On Linux or FreeBSD, set `archive` to the filename for your platform and check it with `sha256sum`.

```sh
archive=qcat-linux-amd64.tar.gz
awk -v file="$archive" '$2 == file' SHA256SUMS | sha256sum -c
```

After the check prints `OK`, extract the archive and install the binary. Make
sure `$HOME/.local/bin` is on your `PATH`.

```sh
tar -xzf "$archive"
cd "${archive%.tar.gz}"
mkdir -p "$HOME/.local/bin"
install -m 755 qcat "$HOME/.local/bin/qcat"
```

For Mosh without a VPN, install the optional helper from the same archive
on the client.

```sh
install -m 755 mosh-qcat "$HOME/.local/bin/mosh-qcat"
```

On macOS, install the Secure Enclave helper from the same directory.

```sh
mkdir -p "$HOME/.local/libexec/qcat"
install -m 755 qcat-se "$HOME/.local/libexec/qcat/qcat-se"
```

Release checksums detect corruption. The macOS binaries are ad-hoc signed and
lack Developer ID signing and notarization.

</details>

<details>
<summary>macOS helper discovery and permissions</summary>

Homebrew installs `qcat-se` in the formula's private `libexec`. A running
Secure Enclave session keeps using the helper it opened at startup, even
after Homebrew removes that version. Restart qcat when you want the session
to use the upgraded version. Clients started with v0.0.8 or earlier still
need their original helper on disk to renew.

For custom installs, qcat resolves its own executable at startup. If it lives
in `bin` or `sbin`, qcat searches the same prefix for `libexec/qcat/qcat-se`,
then `libexec/qcat-se`, then `sbin/qcat-se`. It also checks
beside the executable. It does not search `PATH` for the helper. An unprivileged process can select an absolute path with
`QCAT_ENCLAVE_HELPER` (legacy alias `QCAT_SE_HELPER`). Discovery skips missing
candidates and stops on an unsafe or broken one.

While the installed helper is intact, qcat launches it from its original
location so wrappers can find sibling programs and libraries. If that
executable changes or disappears, qcat can restart the standalone release
helper from a private copy captured when the session opened. For custom
helpers with install-relative dependencies, keep the versioned installation
available until its sessions end. An execute-only native helper can run
from its original location. Recovery after removal requires a readable helper.

The helper must be a regular executable owned by root or the current user.
Only its owner may have write permission. It also checks directory and symlink ownership and
permissions along the resolved path. For unprivileged installs it permits group-writable
directories shared by qcat and its helper, so the installation group is trusted
to replace both. These checks use POSIX mode bits. Root requires a root-owned
installation and ignores helper overrides. Set-ID processes cannot launch the helper.

</details>

## Pairing and first SSH connection

You can [pair with a one-use invitation](#pair-with-a-one-use-invitation)
or exchange public files. Both methods leave SSH host key checks and
login authentication in place.

### Pair with a one-use invitation

On a new server, initialize the identity once. Keep the service running
with discovery enabled. This example shares SSH on the loopback interface.

```sh
qcat identity init --name home
qcat serve --discover --tcp 22=127.0.0.1:22
```

If the server is already running with `--discover` or `--qr`, keep using it.
In a second terminal on the server, use the same account and configuration.

```sh
qcat pair
```

This opens a two-minute window for one device. To choose a local name
for the new client in advance, use `qcat pair laptop`. Scan the invitation
directly from the intended server or get the complete link from its
operator over a trusted, private channel. Keep it out of logs and browser
history.

* **Scan** — On iPhone or iPad, choose **Scan QR code or paste link** in
  QuantumCat. Tap **Scan QR code**, scan the invitation, then tap
  **Request pairing**.
* **Paste** — On Mac, Android, iPhone or iPad, paste the entire private
  link, including `#pair=`, and choose **Request pairing**.
* **Standalone CLI** — Create a client identity once, then paste the
  invitation at the prompt. The optional device label is shown on the server.

```sh
qcat identity init --name laptop
qcat join --device laptop home
```

Compare all six digits on the client and the server. Cancel if any digit
differs. If they match, confirm on **both devices**, in either order.

* **Client** — Choose **Codes match** in the app or enter `y` at the
  interactive `qcat join` prompt.
* **Server** — Choose a local name or press Enter to accept the suggestion.
  The device label is self-reported. Enter `y` to allow this device to
  access **all published services**, or press Enter to decline.

The server waits for both confirmations before granting access. Both
devices must support this flow. If either side uses an older invitation
protocol, update both before trying again. Existing pairings still work.

Whether you scan or paste a private invitation, the app or `qcat join`
verifies the server's signed approval for this request and saves the server
automatically. [Public links and QR codes](#pair-with-a-qr-code-or-link)
and [`.qpeer` files](#exchange-public-files) still require a full server ID
comparison.

With the standalone CLI, connect using your SSH username.

```sh
ssh -o 'ProxyCommand=qcat connect home %p' alice@home
```

After both confirmations, a lost reply or local save failure can leave the
server grant in place. Check the server before retrying. To revoke access,
run `qcat --app=false peer remove ALIAS` in the server's configuration,
replacing `ALIAS` with the local name you chose for the client. A standalone
client's peer store also authorizes peers for any services it publishes.
See [discovery privacy and lifetime](#pair-with-a-qr-code-or-link) before
publishing. Relay access is managed separately.

### Exchange public files

This example connects a laptop to a server called `my-server` with SSH listening
on `127.0.0.1:22`. The name is a local alias. Each device keeps its own
`identity.json`. Exchange only the public `.qpeer` files over an authenticated
channel. Before importing a file, compare its full `PeerID` with the sender's
`qcat identity show` output out of band. Importing a peer on the server
authorizes it to use the services you publish.

**On the laptop**, create an identity and send `laptop.qpeer` to the server.

```sh
qcat identity init --name laptop > laptop.qpeer
```

In Windows PowerShell 5.1, use `cmd /d /c "qcat identity init --name laptop > laptop.qpeer"`
to write the descriptor as UTF-8. PowerShell 7.4 and later can use the command above.

**On the server**, create its identity, import the laptop, and publish SSH.

```sh
qcat identity init --name my-server
qcat peer add laptop laptop.qpeer
qcat serve --tcp 22=127.0.0.1:22 --export my-server.qpeer
```

Leave `qcat serve` running and send `my-server.qpeer` back to the laptop. The
file exported by `serve` includes the endpoint the laptop needs to connect.

**Back on the laptop**, import the server and connect. Replace `alice` with
your SSH username on the server.

```sh
qcat peer add my-server my-server.qpeer
ssh -o 'ProxyCommand=qcat connect my-server %p' alice@my-server
```

SSH still checks the server's host key and authenticates your login. To use
`ssh my-server` and `mosh-qcat my-server`, save the alias in `~/.ssh/config`.

```sshconfig
Host my-server
    User alice
    ProxyCommand qcat connect my-server %p
```

## Pair with a QR code or link

For a private invitation that also requests client authorization, use
[`qcat pair`](#pair-with-a-one-use-invitation). The public links below
only share the server's published details.

Use discovery to share the server side of a pairing. First authorize the
client on the server as [above](#pairing-and-first-ssh-connection). Then
add `--qr` to your usual server command.

```sh
qcat serve --qr --tcp 22=127.0.0.1:22
```

After registration, the server prints a link and QR code to stderr. The
public descriptor still goes to stdout. Use `--discover` for just the link.
To show the code again, run `qcat qr` in another terminal with the same
configuration. To share an existing pairing, run `qcat qr my-server`.
Both commands verify the live record against the saved keys.

Scan in the [iOS app](ios/README.md#pair-by-qr-code-or-link) or paste the
link in [macOS](macos/README.md#pair-by-link-or-share-a-qr-code),
[iOS](ios/README.md#pair-by-qr-code-or-link) or
[Android](android/README.md#pair-with-a-discovery-link). On another
computer, copy the server's entire link into the following command.
For every public link, including one scanned as a QR code, compare the full
ID with the operator's `qcat identity show` over a trusted channel before
adding the peer.

```sh
qcat peer add my-server 'https://discover.qcat.dev/peer/<FULL_BASE32_ID>'
```

**Discovery is opt-in and public.** Anyone with the ID can look up the
server's public keys and relay region. The directory sees the ID and
requester's IP address. The relay map provider also sees lookup requests.
Keep the link out of public logs if you want to limit who sees it.

The server publishes at startup and signs an hourly refresh. A clean
shutdown attempts to withdraw the record immediately. If the server loses
power or connectivity, its public record stays available for up to 30 days
after the last refresh. A listing alone does not mean the server is online.

Discovery accepts a refresh or route change at most once every 30 minutes
per server. It allows one quick restart after a signed withdrawal. If you
restart repeatedly, the server keeps running and retries publication after
the displayed delay. If a crash left the same keys and route listed, the
server can verify that record and show its QR code immediately.

**Upgrade all readers of a shared store before saving a new discovery
pairing.** This includes running servers and apps that sync pairings.
Older readers reject the new `Relay` field. An older server that repeatedly
fails to read its peer list can revoke all active authorizations. Current
readers ignore unfamiliar optional fields in public `.qpeer` files.

New discovery pairings save the signed map provider and region alongside
the server keys and an offline copy of the relay nodes. On connect, the
client uses a cached map for up to an hour. Once stale, it checks the
provider's map, sending the ETag when available. The provider sees the
requester's IP address. The request contains no peer ID or region.
If the map is unavailable or invalid, the client uses a validated cached
copy or the nodes saved at pairing.

Refreshing the map can change the nodes and their order within the saved
region. It cannot change the provider, region or pinned server keys.
Pair again to change those. Existing pairings and file imports keep their
original routing behavior. Connecting does not require a live discovery
record. Remove the client from the server to revoke its pairing.

The default directory supports the public Tailcat map and the
[qcat.dev map](https://qcat.dev/derpmap.json). Relay admission is separate.
For private relay maps, use a public descriptor file or
[host a discovery service](deploy/discovery/README.md#private-relay-maps).

## Mosh, forwarding, and SOCKS5

For each service you want, add its flags to the server's `qcat serve` command. Keep
`--tcp 22=127.0.0.1:22` for SSH. Use `--export` only when writing a new
descriptor file.

| Use | Additional server flags | Laptop command |
| --- | --- | --- |
| Mosh with the CLI | `--udp 60000:61000=127.0.0.1:60000` | `mosh-qcat my-server` |
| HTTP on server port 8080 | `--allow-target 127.0.0.1:8080` | `qcat forward my-server 18080:127.0.0.1:8080` |
| DNS over UDP on server port 53 | `--udp 1053=127.0.0.1:53` | `qcat forward --udp my-server 1053:1053` |
| SOCKS5 for `example.com:443` | `--allow-target example.com:443` | `qcat socks --listen 127.0.0.1:1080 my-server` |

### Mosh

With the QuantumCat VPN connected and SSH and UDP ports published, use
ordinary Mosh with the server's internal name, for example
`mosh mini.qcat.internal`.

Without the VPN, use the standalone `mosh-qcat` helper. It replaces the
former `qcat mosh` command. Put `mosh-qcat` and `qcat` from the same build
on your `PATH` along with `ssh` and `mosh-client`. The remote SSH account
needs a POSIX-compatible shell and `mosh-server`.

```sh
mosh-qcat my-server
mosh-qcat --ssh-host alice@my-server my-server -- tmux attach
```

The helper starts `mosh-server` over SSH, forwards its chosen UDP port with
`qcat forward`, and runs `mosh-client` on the laptop. Leaving Mosh stops
that forward. Use `mosh-qcat --help` for fixed or remapped ports, SSH
aliases, and the remote executable path.

### Forwarding and SOCKS5

The HTTP example is reachable at `http://127.0.0.1:18080/` on the laptop, and
the DNS forward listens on `127.0.0.1:1053`. Any local process can use a
forwarding or SOCKS5 listener while it is open. To use SOCKS5 with DNS
resolution on the server, run the following in a second terminal.

```sh
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

For scripts, use local port `0` to let the OS choose a free port. Both TCP
and UDP forwards support `--json`, which writes one line to stdout when the
listener and its control endpoint are ready. For example,
`qcat forward --udp --json my-server 0:53` might print
`{"network":"udp","address":"127.0.0.1:52134"}`. Diagnostics go to stderr.
Supervisors can add `--exit-on-stdin-close` and keep a pipe open to the
child's stdin. Closing the pipe stops just that forward.

## Operating a server

For a persistent SSH and Mosh server, adapt the service template for
[macOS launchd](deploy/macos/com.quantumcat.server.plist),
[Linux systemd --user](deploy/systemd/qcat.service), or
[FreeBSD rc.d](deploy/freebsd/qcat). The forwarding process runs unprivileged.
The macOS and Linux templates assume `~/.local/bin/qcat`. For a Homebrew
installation, use the absolute path printed by `command -v qcat` in the template.

### Tunnel session limits

By default, `qcat serve` keeps up to 256 tunnel sessions per paired identity.
To change that limit, add `--max-sessions-per-identity` to your server command.
For example, to allow up to 1,024 sessions per identity on an SSH server, run

```sh
qcat serve --max-sessions-per-identity 1024 --tcp 22=127.0.0.1:22
```

The flag accepts 16 through 4096. Each tunnel counts as one session regardless
of how many TCP connections or UDP flows it carries. A single command can
use multiple tunnels. For example, with the SSH alias above, `mosh-qcat`
uses `qcat connect` for SSH and `qcat forward` for UDP.

When an identity reaches its limit, a new tunnel replaces that identity's
least recently established or renewed tunnel. This can interrupt existing
connections. The server allows 4,096 sessions in total across all identities.

### Configuration directories

On Windows, qcat creates new identities in `%USERPROFILE%\.config\qcat`.
If only the previous location, `%LOCALAPPDATA%\qcat`, has an identity or
peers directory, qcat continues to use it. If both locations have data,
choose one explicitly. For example, to use the previous location for this
PowerShell session, run

```powershell
$env:QCAT_CONFIG_DIR = Join-Path $env:LOCALAPPDATA 'qcat'
qcat identity show
```

The `--config DIR` flag takes precedence over `QCAT_CONFIG_DIR`. Neither
setting moves keys or merges peer lists. Keep the same directory for all
commands that use a given identity. On macOS, Linux, and FreeBSD the default
is `~/.config/qcat` unless `XDG_CONFIG_HOME` is set.

Keep software-backed identities on one device. Backups and roaming profiles
can include the private key. If your profile syncs across devices, choose a
private, local directory before running `identity init`.

On Windows, qcat checks the identity directory and its parents. It accepts
the standard Authenticated Users Modify grant on a verified fixed NTFS drive
root. Ordinary folders still have stricter checks. If qcat rejects a path,
leave system permissions in place and use a private directory.

### Peers and revocation

```sh
qcat peer list
qcat peer show laptop
```

Run `qcat peer remove laptop` **on the server** to revoke the laptop's access and
close its tunnels. Removing `my-server` on the laptop stops local clients paired
with that server.

### Status and shutdown

`qcat status` shows locally managed sessions as JSON. Starting with v0.0.8,
each entry in a session's `Peer` map reports its send path.

| `Path` | Meaning |
| --- | --- |
| `direct` | The selected UDP endpoint is in `CurAddr`. |
| `derp` | The next send uses DERP. Path discovery may also try UDP. |
| `peer-relay` | The selected UDP relay is in `PeerRelay`. |
| `unknown` | There is too little information to identify the path yet. |

`Relay` names the peer's home DERP region even on a direct path. `LastHandshake`
records the last successful WireGuard handshake. A session with no running
backend reports `null`. An empty result (`{}`) means there are no managed sessions.

In the [Mac app](macos/README.md#inspect-a-tunnel) or
[iOS app](ios/README.md#inspect-a-tunnel), select a connected server and open
**Tunnel activity** for the same transport fields. The apps report their
own VPN sessions. The CLI reads its local control sockets.
To graph round-trip time and packet loss, choose **Start** under **Ping6**
in either app. The chart covers up to two minutes of ICMPv6 echoes to
the selected server. See [how to read the chart](ios/README.md#measure-latency-and-packet-loss).

When a client starts or recovers on a relay, it immediately tries to find a
direct UDP path. Further attempts wait 1, 2, 4, 8, 16, 32, 64 and then 128
seconds. The delay stays at 128 seconds while continuously relayed. Every
successful 30-second health check inspects the path. Seeing a direct path
clears the delay, so a later fallback can restart discovery at the next
check. Existing connections keep using the relay during discovery.

For transport logs on stderr, add `--verbose` before positional arguments,
for example `qcat connect --verbose my-server 22`. Initial connection
requires DERP. After 45 minutes, clients on a direct path try to renew
through the tunnel using [SOCKS5](PROTOCOL.md#renewal-over-socks5).
The server handles `rekey.qcat.invalid:1` locally on TCP port 1. Remove
any conflicting `--tcp` or `--allow-target` entries before upgrading.

Clients retry over DERP if the stream stalls or the server lacks the new
service. A direct session can survive a relay outage while authenticated
renewal succeeds. If neither path works before the one-hour lease expires,
the server removes the tunnel and existing application connections may
need restarting. To revoke access, remove the peer on the server. Removing
a relay grant alone does not stop direct renewal.

Run `qcat down my-server` to stop local client sessions for `my-server`.
To stop a foreground `qcat serve`, press Ctrl-C or run `qcat down serve` from
another terminal with the same configuration directory. The service templates
restart qcat when its process exits. Use the service manager to stop a
supervised server.

| Service | Stop command |
| --- | --- |
| Linux systemd user service | `systemctl --user stop qcat.service` |
| macOS launchd agent (run as the logged-in user) | `launchctl bootout "gui/$(id -u)/com.quantumcat.server"` |
| FreeBSD rc.d service (run as root) | `service qcat stop` |

### Upgrading older installations

Both ends need compatible bootstrap versions. If your identity predates
identity-file version 3, reinitialize it and re-pair the devices.
Former `qcat up` and `serve --tun` users can reuse compatible pairings with
SSH, forwarding, or SOCKS5.

## Technical details

- **Network paths.** The devices first contact each other through a DERP relay.
  Tailscale's `magicsock` tests UDP paths so traffic can move to a direct link.
  WireGuard encrypts application traffic on either path. The relay can see
  connection metadata but cannot read the traffic. Pairing requires no
  Tailscale account or coordination server.
- **Post-quantum cryptography.** Each device signs the handshake with its
  ML-DSA-87 identity key. A fresh ML-KEM-1024 exchange supplies the secret
  used to derive a WireGuard preshared key for the session.
- **Key storage.** On Apple silicon Macs running macOS 26 or later, QuantumCat
  defaults to the Secure Enclave for identity signing and for the client's
  temporary ML-KEM private key. Windows, Linux, and FreeBSD use software-backed keys.
- **TLS diagnostics.** qcat ignores an inherited `SSLKEYLOGFILE` so a shell's
  debugging settings cannot enable TLS key logging for relay connections.

See the [wire protocol](PROTOCOL.md) for the handshake and renewal sequence,
the [design and threat model](DESIGN.md) for what a relay can observe, and the
[Tailcat integration notes](third_party/tailcat/QUANTUMCAT.md) for transport changes.

## Build from source

Use Go 1.27.5 or newer. On a supported Mac, also run `make helper` to build the
Swift helper beside `bin/qcat`. Run `./bin/qcat debug` to check its capabilities.

```sh
make build
./bin/qcat version
./bin/mosh-qcat --help
make test
go vet ./...
```

To try the local builds together, put the build directory first on your
path with `export PATH="$PWD/bin:$PATH"`. On Windows, run
`go build -o qcat.exe ./cmd/qcat` and
`go build -o mosh-qcat.exe ./contrib/mosh-qcat` from PowerShell.

Local builds report `devel` and the commit. Use `make build VERSION=vX.Y.Z`
to stamp a release version.

## Further reading

- [Release checklist](docs/RELEASING.md) — validation of the packaged helper on Apple Silicon.
- [Apache 2.0 license](LICENSE).
