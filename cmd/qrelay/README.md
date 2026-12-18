# qrelay

Run a DERP relay for a set of QuantumCat servers. Clients can connect from any
address. A packet may pass if either its source or destination is an approved
server transport key. This also permits traffic between two approved servers.
Two ordinary clients cannot use the relay to reach each other.

qrelay uses the upstream Tailscale DERP and STUN packages. The same filter
covers native DERP, fast start, and WebSocket DERP. STUN and HTTPS latency
probes are public. The relay does not inspect the qcat handshake or require a
client identity list. Each qcat server still authenticates its paired clients.

## Configure

1. Obtain each server's **public** descriptor from `qcat serve --export`
   over a trusted channel. Put the files in a dedicated `peers/` directory
   next to `qrelay.yaml`. File names must end in `.qpeer`.
2. Copy the exact `PeerID` from each approved export into `servers`.
   Replace the placeholder below. Files whose IDs are absent grant no access.
3. Point the hostname directly at the relay. Allow TCP 443 and UDP 3478.
   The process needs permission to bind TCP 443, read the configuration and
   exports, and write its private state directory.

```yaml
hostname: relay.example.com
state_dir: /var/db/qrelay
peers_dir: peers
listen: ":443"
stun: ":3478"
servers:
  - qpeer:<replace-with-the-exported-ID> # primary server
```

Relative paths use the YAML file's directory. The example shows the defaults for
`peers_dir`, `listen` and `stun`. On Unix, keep the configuration and exports
owned by root or the service user, with no group or world write access.
Use a private state directory (0700) and keep it out of source control.
Keep the YAML, its comments, the exports and usage logs private too.

**Trust the entire export.** A qpeer ID identifies the long-lived identity
key. It does not sign the endpoint. The operator must verify the association
between that identity and the DERP routing key in the exported endpoint.
An identity-only descriptor lacks the required endpoint. Never copy a
server's private identity or use a client-supplied export for enrollment.

## Run

Build from the repository root with the Go toolchain specified by `go.mod`.

```sh
go build -trimpath -o ./bin/qrelay ./cmd/qrelay
./bin/qrelay -config /etc/qrelay/qrelay.yaml -check
./bin/qrelay -config /etc/qrelay/qrelay.yaml
```

Run the check as the service user. It validates the YAML and peer files
without opening listeners or creating keys. Startup requires at least one
locally approved server and an unambiguous transport key for every listed
identity. After editing the local list or replacing an export, check it and
restart the process. A restart disconnects active clients.

The state directory holds a derper-compatible `derper.key` and the `certs/`
cache. A missing key is generated on first use. The ACME client accepts the
Let's Encrypt terms and uses TLS-ALPN-01 on TCP 443. Keep that port reachable
for renewal. There is no TCP 80 listener.

## Refresh additional servers from a registry

To authorize more servers without restarting qrelay, add both of these
top-level settings to the YAML. Omit both for a static relay.

```yaml
registry_url: https://registry.example.com/v1/servers.json
registry_token_file: registry.token
```

Give each relay a distinct read-only bearer token. The token file contains
64 lowercase hexadecimal characters and an optional final newline. On Unix,
make the service user the owner and use mode 0400 or 0600. Relative paths
start in the YAML directory. The `-check` command validates the settings and
reads the token locally without contacting the registry.

**The registry can authorize forwarding.** Trust its HTTPS endpoint and
restrict who can grant access to transport keys. When a member uploads
an unsigned server export, the member vouches for the server. This leaves
the key holder unverified. Never use the registry for client pairing.
qrelay rejects redirects. A registry row matching a locally pinned peer ID
or transport key is ignored. Revoking a local pin requires removing it
from the local configuration and any corresponding registry entry.

qrelay fetches the feed at startup and then about once a minute with
`Authorization: Bearer` and the last valid ETag in `If-None-Match`. A
`304 Not Modified` confirms freshness in memory without rewriting the file
or reloading the policy. A changed response must return `200 OK`, a new
strong ETag and `application/json`. The following is a valid empty feed.

```json
{"version":1,"revision":0,"servers":[]}
```

Use compact JSON in the field order shown. Each entry contains `peer_id`
(canonical qpeer ID) followed by `node_key` (`nodekey:` and 64 lowercase hex
digits). Sort entries by ascending ASCII peer ID and keep both fields unique.
Increase the nonnegative integer revision for every change, including
revocations. The feed is limited to 4,096 servers and 1 MiB.

qrelay saves each validated update and its ETag together in a private
`registry.json` under `state_dir` before switching the packet filter. New
rules apply to the next packet on existing connections. An empty feed
removes all registry grants. A failed refresh keeps the previous policy
for up to 24 hours after the last successful check, so revocations can
be delayed during an outage. At restart the age limit uses the last full
download. A stale cache requires a fresh download. Local pins remain active
regardless of registry availability.

## Publish a DERP map

To let servers fetch the map from this relay, add `derp_map: regions.json`
to the top level of the YAML and put a trusted DERP map alongside it.
Use a separate file containing only public routing information. For example,
a single region can look like this.

```json
{
  "Regions": {
    "901": {
      "RegionID": 901,
      "RegionCode": "example",
      "RegionName": "Example",
      "Nodes": [
        {"Name": "901a", "RegionID": 901, "HostName": "relay.example.com",
         "DERPPort": 443, "STUNPort": 3478}
      ]
    }
  }
}
```

The relay validates the map at startup and serves a JSON snapshot at
`/derpmap.json`. Omitting `derp_map` leaves that endpoint disabled.
For the example above, pass
`--derp-map https://relay.example.com/derpmap.json --region 901`
to `qcat serve`. A server starting with this setting needs access to that URL.

## Use and monitor

Configure the approved qcat server separately with `--derp-map` and
`--region` and distribute its updated public descriptor to clients. Listing
a server here does not redirect existing sessions. When its transport key
changes, install a fresh trusted export.

`GET /derp/probe` checks HTTPS availability. A forwarding test must include
an approved server. Generic two-client DERP mesh probes will fail by design.
The relay reports nonempty one-minute intervals to stderr and flushes on
orderly shutdown. For each static pin, `admitted_in_bytes` and `admitted_out_bytes`
count payloads addressed to and sent by that server, respectively. Registry
grants share one `server=registry` counter pair to keep their identities out
of the log. Counters include packets for offline destinations and exclude transport
overhead. Use them for diagnostics. They do not measure delivery or billed
network traffic. `denied_packets` counts policy drops across all clients.

The policy restricts forwarding. Unpaired clients can still connect and
send traffic toward approved servers, so monitor resource use. The current
implementation caps simultaneous TCP connections at 512, closes streams
after 64 consecutive policy drops, and rejects mesh commands and unknown
client frame types. Run `go test -race ./cmd/qrelay` when upgrading Tailscale.
