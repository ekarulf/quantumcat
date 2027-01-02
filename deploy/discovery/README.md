# QuantumCat discovery

This Cloudflare Worker serves the [QR pairing flow](../../README.md#pair-with-a-qr-code-or-link)
at `https://discover.qcat.dev/peer/<FULL_BASE32_ID>`. The public root
redirects visitors to [qcat.dev](https://qcat.dev/). There is no peer index
or search endpoint. Anyone who knows a server ID can read the active record.
The same link works again if that identity publishes a new record.

Discovery is independent of the relay allowlist and the server's own client
list. A heartbeat proves recent use of the identity key. It cannot guarantee
reachability, identify the human operator or grant relay admission. A peer
can advertise transport keys it does not control. Clients still verify the
server when connecting and operators must authorize each client.

## Register, refresh, withdraw

Use the same URL for every request. The path holds the 52 uppercase base32
characters following `qpeer:`, without padding. Timestamps are Unix
milliseconds. Responses ask clients and intermediaries to avoid caching.

1. `HEAD` issues a challenge, including for an unlisted ID. A 204 response
   carries `Qcat-Issued`, `Qcat-Nonce` and `Qcat-Current`. The last header is
   the last accepted nonce or the empty string. Requesting a challenge
   leaves other pending challenges valid.
2. `PUT` sends an `application/json` envelope with a signed record. The
   Worker verifies the identity, route, signature and challenge. It accepts
   one write per generation and returns 204. A 409 requires a fresh
   challenge. The server publishes immediately and refreshes hourly.
   Each record expires 30 days (720 hours) after the signed issue time.
   Each successful refresh starts a new 30-day period. Reading a
   record never extends its lifetime.
3. `GET` returns the signed envelope or 404. Browsers requesting HTML
   get a pairing guide. Clients check the signature, origin, full ID,
   transport keys, route and expiry locally before saving a pairing.
4. On shutdown the server requests a fresh challenge and signs a
   `DELETE` with equal issue and expiry times. It skips withdrawal if
   another process updated the record. Successful withdrawal makes the
   record unreadable immediately. The directory retains a marker for
   at least one minute and through the remaining refresh window to
   prevent replay and repeated re-registration. If withdrawal fails,
   normal expiry still applies.

### Minimum refresh interval

The directory accepts a new signed issue time at least 30 minutes after
the previous one for the same ID, including when the route or transport
keys change. A valid early `PUT` returns HTTP 429 with `Retry-After` in
seconds. It leaves the existing nonce, expiry, row and alarm untouched.
The publisher waits and obtains a fresh challenge. Signed withdrawals
remain available throughout the window. A withdrawn server may republish
once immediately. Withdrawing again within 30 minutes of that restart
does not grant another immediate publication.

If a live record exists, the cooldown response includes its signed JSON.
The CLI can display the pairing link after checking the original signature,
expiry, current nonce, keys and route. It does not assume ownership of
that earlier publication or withdraw it on shutdown. A withdrawn record
returns no body. Pairing lookups and hourly renewals work as usual.

For a continuously running server, hourly refreshes use 24 `HEAD` and
24 `PUT` requests per day. Startup, withdrawal, lookups and retries add
requests. Transient failures trigger exponential backoff up to one hour.
The challenge still expires after 60 seconds.

The envelope contains `record` and `signature`, in that order. Sign the
UTF-8 encoding of the compact JSON record with ML-DSA-87 and context
`qcat-discovery-v1`. Its fields, in order, are `v` (1), `origin`, `method`,
`id` (including the prefix), `publicKey`, `node`, `disco`, `network`,
`region`, `issued`, `expires` and `nonce`. Use standard padded base64 for
binary values. See the [Go client](../../internal/discovery/record.go) and
[Worker verifier](src/protocol.js) for the exact encoding.

Both sides recompute the ID from the SHA-512/256 digest of the bytes
`qcat-peer-v1` followed by the public identity key. The Worker binds a
60-second challenge to the origin, ID, issue time and previous accepted
nonce using HMAC-SHA-256 with a per-shard secret. The signed method keeps
publication and withdrawal distinct.

The public directory accepts only configured region IDs from the
[Tailcat](https://tailcat.dev/derpmap.json) and
[QuantumCat](https://qcat.dev/derpmap.json) maps. The publisher matches
the server's exported route against the map, including node order and TLS
settings. Clients reconstruct the endpoint from the provider's map. The
directory accepts no user-supplied hostnames, map URLs, names, client
lists or service definitions. Discovery and map requests expose source
IP addresses to the respective operators.

For a new discovery pairing, the client keeps the signed network and
region in the local `Relay` field. A private map also retains the chosen
discovery origin. The client checks the map on connection once its cache
is an hour old. The request is a GET for the whole map with
`If-None-Match` when available. A 304 renews the cached map. A failed
request or unusable region falls back to a validated cached copy or the
nodes saved at pairing.
This never needs a new peer lookup and never replaces the pinned keys.
The directory continues to serve the same signed record.

Upgrade every reader of a shared peer store before saving new discovery
pairings. Older readers reject the optional `Relay` field. File imports
and exports omit the refresh settings.

## Interactive pairing

Run `qcat pair` in another terminal using the same configuration as
`qcat serve --discover`. The printed invitation includes a private
`#pair=` fragment. Share it only with the device being enrolled. Both
devices display a code. Compare all six digits, choose **Codes match**
on the client (or enter `y` in `qcat join`) and approve on the server.
Neither action alone grants access. Either can happen first. Anyone with a
copy of the invitation can occupy the single slot. If a code differs,
decline and generate a fresh invitation.

The directory accepts secure WebSocket upgrades at
`/peer/<FULL_BASE32_ID>/pair` for active records only. Both endpoints
use the existing write rate limit. Browser requests with an `Origin`
header are rejected. The native clients send the following headers.

| Header | Value |
| --- | --- |
| `Qcat-Pair-Channel` | SHA-256 of the 32-byte invitation secret, encoded as unpadded base64url |
| `Qcat-Pair-Role` | `server` or `client` |
| `Qcat-Pair-Issued` | Server only, increasing Unix milliseconds within 30 seconds of directory time |
| `Qcat-Pair-Signature` | Server only, standard padded base64 signature over the compact UTF-8 JSON array `[origin,id,channel,issued]` using ML-DSA-87 context `qcat-pair-open-v1` |

The array uses the full `qpeer:` ID and a numeric timestamp. The server
opens one session per active record. One client with the matching channel
can join that session. The Worker forwards a client request, up to one
client confirmation and one final server reply, each an encrypted binary
frame of at most 12 KiB. A denial can arrive before confirmation. The endpoints verify
the messages locally. The Worker closes both sockets after the reply,
on disconnect, on withdrawal, on registration expiry or after two minutes.
Reconnects require a new invitation.

The directory sees the server ID, channel, connection addresses, timing
and message sizes. The invitation secret stays on the endpoints. Only
the latest accepted opening timestamp is added to the registration row
to reject replay. WebSocket attachments hold temporary session state
during hibernation. The Worker does not queue requests, persist messages
or change relay grants. Normal hourly refreshes need no pairing socket.

The [client and server](../../internal/discovery/pair.go) seal each message
with AES-256-GCM using the invitation secret, a fresh random nonce and the
signature context as additional authenticated data. The client signs the
server link, channel, transport keys, device label, client identity key and
a fresh 32-byte nonce with ML-DSA-87 under `qcat-pair-request-v2`. The
displayed code comes from the first eight bytes of the request's SHA-256
digest interpreted as a big-endian integer modulo one million. When the
client confirms, it signs the full request digest under `qcat-pair-confirm-v2`.
The server verifies this signature with the requesting device's key and
waits for the operator's approval before committing the grant. It signs
the request digest, decision and SHA-256 of the encrypted confirmation
under `qcat-pair-decision-v2`. A denial has a null confirmation digest.
The client saves only after verifying the approval for its exact request
and confirmation. The new signing contexts prevent mixed-version pairing.
The Worker still transports older exchanges between two older endpoints.

## Operate the Worker

Run these commands from this directory with Node.js 22.19.0 or newer and npm.
Tests use disposable identities and Miniflare's local SQLite storage.

```sh
npm ci
npm test
```

The Discovery Worker check runs these tests on every pull request,
including Dependabot updates. It bundles the Worker with Wrangler's
dry run and runs it locally without Cloudflare credentials.

Dependabot checks npm dependencies weekly and groups Wrangler and
Miniflare updates. Miniflare currently pins an affected version of
`ws`. The override in `package.json` covers only affected 8.x releases.
Remove it once Miniflare requires `ws` 8.23.4 or newer.

Check the Cloudflare account, Worker name, domain, origin, accepted
regions and rate limit namespaces in [wrangler.json](wrangler.json).
Run `npm run deploy` to publish the configured domain and create the
SQLite-backed Durable Object namespace. Keep deployment credentials
outside the repository. Review usage and billing in Cloudflare.

Each existing shard adds missing `restartAfter` and `lastOpen` columns to
`peers` on first use. Older builds that use positional inserts need explicit column
names before they can write to the upgraded table.

The first base32 character chooses one of 32 shards. Each shard allows
256 active rows including withdrawal markers. The Worker limits writes
to 12 KiB and configures per-IP rate limits for reads and writes.
These bounds reduce abuse but a caller can still create many identities
and exhaust a shard. Lookup filters expired rows even if a
[cleanup alarm](https://developers.cloudflare.com/durable-objects/api/alarms/)
has been delayed. Avoid logging full request paths, headers or bodies.

## Private relay maps

Use a separate Worker and domain. Change the name, custom domain,
`vars.ORIGIN` and rate limit namespaces. Set `vars.REGIONS.private` to
the permitted numeric region IDs. Set `vars.PRIVATE_MAP` to the DERP map
JSON object. The Worker serves this map publicly at `/derpmap.json`.
Only include relay information you intend to disclose. To accept just
your own map, remove the other networks from `vars.REGIONS`.

```sh
qcat serve --qr --tcp 22=127.0.0.1:22 \
  --discovery-url https://discover.example.org \
  --derp-map https://discover.example.org/derpmap.json --region 101
qcat qr --discovery-url https://discover.example.org
```

Replace the example origin and region with your own. Use a specific
region to preserve the map's node order. Only import links with
`qcat peer add` from operators you trust to supply relay addresses.
The apps accept links on the built-in domain only. Use a verified
`.qpeer` file for app pairing with other domains.
