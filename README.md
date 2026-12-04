<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/logo-light.png">
    <img src="docs/logo-light.png" alt="QuantumCat" width="720">
  </picture>
</p>

QuantumCat (`qcat`) connects two devices over WireGuard so you can SSH, run Mosh,
or forward individual services without a Tailscale account, a coordination
server, or an inbound public port. Peers authenticate with ML-DSA-87 and use a
fresh ML-KEM-1024 exchange to derive each session's WireGuard preshared key.
They meet through a DERP relay and switch to direct UDP when possible. The relay
can carry encrypted traffic but cannot impersonate a paired device or decrypt the tunnel.

> [!WARNING]
> QuantumCat is experimental. Its bootstrap protocol needs independent cryptographic
> review before use with sensitive production traffic.

## Install

Homebrew provides `qcat` for Apple Silicon with macOS 26+ and for x86-64 or ARM64 Linux.

```sh
brew install ekarulf/tap/qcat
```

FreeBSD amd64 users can install a release archive. Archives are also available
for macOS and Linux. Install the same version on both devices.

<details>
<summary>Install from a release archive</summary>

Download your archive and the matching `SHA256SUMS` from [GitHub Releases](https://github.com/ekarulf/quantumcat/releases).

| Platform | Archive |
| --- | --- |
| Apple Silicon, macOS 26+ | `qcat-darwin-arm64.tar.gz` |
| Linux x86-64 | `qcat-linux-amd64.tar.gz` |
| Linux ARM64 | `qcat-linux-arm64.tar.gz` |
| FreeBSD amd64 | `qcat-freebsd-amd64.tar.gz` |

In the download directory, use `shasum` to verify the macOS archive.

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

Homebrew installs `qcat-se` in the formula's private `libexec`. Restart running
qcat services after an upgrade, before `brew cleanup` removes the old version.

For custom installs, qcat resolves its own executable at startup. If it lives
in `bin` or `sbin`, qcat searches the same prefix for `libexec/qcat/qcat-se`,
then `libexec/qcat-se`, then `sbin/qcat-se`. It also checks
beside the executable. It does not search `PATH` for the helper. An unprivileged process can select an absolute path with
`QCAT_ENCLAVE_HELPER` (legacy alias `QCAT_SE_HELPER`). Discovery skips missing
candidates and stops on an unsafe or broken one.

The helper must be a regular executable owned by root or the current user.
Only its owner may have write permission. It also checks directory and symlink ownership and
permissions along the resolved path. For unprivileged installs it permits group-writable
directories shared by qcat and its helper, so the installation group is trusted
to replace both. These checks use POSIX mode bits. Root requires a root-owned
installation and ignores helper overrides. Set-ID processes cannot launch the helper.

</details>

## Pairing and first SSH connection

This example connects a laptop to a server called `outpost` with SSH listening
on `127.0.0.1:22`. The name is a local alias. Each device keeps its own
`identity.json`. Exchange only the public `.qpeer` files over an authenticated
channel. Before importing a file, compare its full `PeerID` with the sender's
`qcat identity show` output out of band. Importing a peer on the server
authorizes it to use the services you publish.

**On the laptop**, create an identity and send `laptop.qpeer` to the server.

```sh
qcat identity init --name laptop > laptop.qpeer
```

**On the server**, create its identity, import the laptop, and publish SSH.

```sh
qcat identity init --name outpost
qcat peer add laptop laptop.qpeer
qcat serve --tcp 22=127.0.0.1:22 --export outpost.qpeer
```

Leave `qcat serve` running and send `outpost.qpeer` back to the laptop. The
file exported by `serve` includes the endpoint the laptop needs to connect.

**Back on the laptop**, import the server and connect. Replace `alice` with
your SSH username on the server.

```sh
qcat peer add outpost outpost.qpeer
ssh -o 'ProxyCommand=qcat connect outpost %p' alice@outpost
```

SSH still checks the server's host key and authenticates your login. To use
`ssh outpost` and `qcat mosh outpost`, save the alias in `~/.ssh/config`.

```sshconfig
Host outpost
    User alice
    ProxyCommand qcat connect outpost %p
```

## Mosh, forwarding, and SOCKS5

For each service you want, add its flags to the server's `qcat serve` command. Keep
`--tcp 22=127.0.0.1:22` for SSH. Use `--export` only when writing a new
descriptor file.

| Use | Additional server flags | Laptop command |
| --- | --- | --- |
| Mosh | `--udp 60000:61000=127.0.0.1:60000` | `qcat mosh outpost` |
| HTTP on server port 8080 | `--allow-target 127.0.0.1:8080` | `qcat forward outpost 18080:127.0.0.1:8080` |
| DNS over UDP on server port 53 | `--udp 1053=127.0.0.1:53` | `qcat forward --udp outpost 1053:1053` |
| SOCKS5 for `example.com:443` | `--allow-target example.com:443` | `qcat socks --listen 127.0.0.1:1080 outpost` |

Mosh uses the SSH alias above to start `mosh-server` on the server, then runs
`mosh-client` on the laptop. Install Mosh on both.

The HTTP example is reachable at `http://127.0.0.1:18080/` on the laptop, and
the DNS forward listens on `127.0.0.1:1053`. Any local process can use a
forwarding or SOCKS5 listener while it is open. To use SOCKS5 with DNS
resolution on the server, run the following in a second terminal.

```sh
curl --socks5-hostname 127.0.0.1:1080 https://example.com/
```

## Operating a server

For a persistent SSH and Mosh server, adapt the service template for
[macOS launchd](deploy/macos/com.quantumcat.server.plist),
[Linux systemd --user](deploy/systemd/qcat.service), or
[FreeBSD rc.d](deploy/freebsd/qcat). The forwarding process runs unprivileged.

### Peers and revocation

The default configuration directory is `~/.config/qcat`. Supported Macs
default to Secure Enclave identity and ephemeral KEM keys. Linux and FreeBSD
store software identities here, so a backup of the directory includes private
key material.

```sh
qcat peer list
qcat peer show laptop
```

Run `qcat peer remove laptop` **on the server** to revoke the laptop's access and
close its tunnels. Removing `outpost` on the laptop stops local clients paired
with that server.

### Status and shutdown

```sh
qcat status          # show locally managed sessions as JSON
qcat down outpost    # stop managed client sessions for outpost
qcat down serve      # stop the local server
```

On current `main`, each entry in the session's `Peer` map reports its send path.

| `Path` | Meaning |
| --- | --- |
| `direct` | The selected UDP endpoint is in `CurAddr`. |
| `derp` | The next send uses DERP. Path discovery may also try UDP. |
| `peer-relay` | The selected UDP relay is in `PeerRelay`. |
| `unknown` | There is too little information to identify the path yet. |

`Relay` names the peer's home DERP region even on a direct path. `LastHandshake`
records the last successful WireGuard handshake. A session with no running
backend reports `null`. An empty result (`{}`) means there are no managed sessions.

For transport logs on stderr, add `--verbose` before positional arguments,
for example `qcat connect --verbose outpost 22`. Clients need DERP to renew
even on direct paths. If renewal fails for the full one-hour lease, the server
removes the tunnel and existing application connections may need restarting.

### Upgrading older installations

Both ends need compatible bootstrap versions. If your identity predates
identity-file version 3, reinitialize it and re-pair the devices.
Former `qcat up` and `serve --tun` users can reuse compatible pairings with
SSH, forwarding, or SOCKS5.

## Build from source

Use Go 1.27.4 or newer. On a supported Mac, also run `make helper` to build the
Swift helper beside `bin/qcat`. Run `./bin/qcat debug` to check its capabilities.

```sh
make build
./bin/qcat version
make test
go vet ./...
```

Local builds report `devel` and the commit. Use `make build VERSION=vX.Y.Z`
to stamp a release version.

## Further reading

- [Design and threat model](DESIGN.md) — what pairing protects and what a relay can observe.
- [Bootstrap protocol](PROTOCOL.md) — signed key exchange, key confirmation, and renewal.
- [Tailcat integration](third_party/tailcat/QUANTUMCAT.md) — changes to the underlying transport.
- [Release checklist](docs/RELEASING.md) — validation of the packaged helper on Apple Silicon.
- [Apache 2.0 license](LICENSE).
