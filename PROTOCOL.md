# Quantumcat bootstrap v1

This pre-release definition freezes PeerID at SHA-512/256, makes the server
sign the canonical transcript bytes with pure ML-DSA-87 instead of their
digest, and replaces the transmitted client PeerID with a nonce-blinded peer
tag. The PeerID change is not identity-file- or pairing-compatible with
earlier builds. The signature and blinding changes are wire-incompatible but
need no additional re-pairing: identity keys and PeerIDs are unaffected.

The [Tamarin models](verification/tamarin/README.md) cover key establishment,
replay handling, server session state, qrelay forwarding and mesh policy.
Run `make verify-protocol` to check the stated properties and example executions.

Network frames: ASCII `QCAT`, version byte `1`, message-type byte, big-endian
uint16 payload length, payload. The header is eight bytes. Hard limit: 32768
bytes. Every type has an exact size; reject unknown types, versions, and trailing
bytes. All integers use big-endian encoding.

| Type | Payload, in order | Bytes |
| --- | --- | --- |
| 1 ClientHello | client peer tag (32), WG public (32), disco public (32), nonce (32), server PeerID (32), reserved zeros (32), Unix timestamp (8), KEM public (1568), signature (4627) | 6395 |
| 2 ServerHello | server PeerID (32), WG public (32), disco public (32), nonce (32), ciphertext (1568), signature (4627), server proof (48) | 6371 |
| 3 ClientFinish | transcript hash (48), client proof (48) | 96 |
| 4 ServerAccepted | transcript hash (48), acknowledgement proof (48) | 96 |

ClientHello signs its unsigned frame, whose header payload length is **1768**
(not the transmitted length 6395), with ML-DSA context
`qcat-handshake-client-v1`. Reserved bytes must be zero.
Public ML-DSA keys are 2592 bytes, obtained from the local pairing store.
PeerID is SHA-512/256 over `qcat-peer-v1` followed by that key. This derivation
is frozen independently of the wire suite. Text IDs use `qpeer:` plus unpadded
uppercase RFC 4648 base32. All 32 identifier bytes are retained.

## Blinded client peer tag

ClientHello does not transmit the client's PeerID. Its first 32-byte field is a
per-handshake tag:

```text
client_peer_tag =
    first 32 bytes of
    HMAC-SHA-384(
        key = client_nonce,
        message =
            "qcat-peer-tag-v1" ||
            client_peer_id
    )
```

The key is the 32 raw nonce bytes from the same ClientHello. The domain string
is the 16 ASCII bytes `qcat-peer-tag-v1` with no length prefix, separator, or
terminator; `client_peer_id` is the 32 raw PeerID bytes. Because every bootstrap
and renewal draws a fresh nonce, the tag differs on every handshake.

The tag is a wire pseudonym, not a credential. The nonce travels in the clear
beside it, so anyone already holding a candidate PeerID or ML-DSA public key can
recompute the tag and test it. Matching a tag only selects which public key the
signature is checked against; ML-DSA-87 remains the sole client authenticator.

The server resolves the tag by recomputing the expected tag for each authorized
PeerID under the received nonce. Each individual comparison is constant time, but
resolution as a whole is not: it returns on the first match, so its duration
depends on where the match falls in the enumeration order. Implementations must
not let that order be attacker-inferable — enumerating a Go map, whose iteration
order is randomized per range, is acceptable; enumerating a fixed slice or
on-disk order would leak the matched peer's position. The authorized set is held
in memory; resolution performs no filesystem enumeration or parsing. A tag that
resolves to no authorized identity is dropped.

Everything after resolution uses the real PeerID: authorization, revocation,
peer and renewal ownership, the per-identity rate limit, the replay key, the
installed session identity, and configuration lookup. The tag is never stored as
an identity.

What the tag does and does not hide on the wire:

* No stable long-lived client PQ identifier appears in ClientHello. An observer
  with no candidate identity cannot link two client instances from their bootstrap
  packets. An observer holding candidates can test each for one HMAC-SHA-384;
  there is no key stretching, and the anonymity set is only as large as the set of
  identities the observer cannot rule out.
* Testing stays possible forever. A stored `(nonce, tag)` pair can be linked
  retroactively once the PeerID is learned by any means, so archived captures are
  not protected by blinding.
* The relay also sees the client's source IP and port, which for most deployments
  is a more stable cross-process identifier than the PeerID was. Blinding does
  nothing about it.
* The client WireGuard node key is the DERP routing identity and is reused for
  every renewal, so all renewals within one running client are linkable
  regardless of the tag. This is deliberate and unchanged.
* Each new client process generates a fresh WireGuard node key, so blinding is
  what removes the remaining protocol-level link across client lifetimes.
* The server's PeerID and transport keys are still sent in the clear, and the
  bootstrap is still trivially recognizable as Quantumcat. See DESIGN.md §22.8.

The canonical transcript is this fixed **3483-byte** concatenation:

```text
"qcat-transcript-v1" || version_byte ||
server_peer_id || server_wg_public || server_disco_public ||
server_nonce || kem_ciphertext || complete_unsigned_client_hello
```

The complete unsigned ClientHello includes its blinded peer tag, timestamp and
reserved bytes, so the tag as transmitted is covered by both the client's
ML-DSA signature and the server's transcript. Substituting a different tag, or
reusing a signature made over other bytes in that field, fails verification.
The transcript serves two distinct roles:

* **ServerHello signs the canonical transcript bytes themselves** with pure
  ML-DSA-87 under the application context `qcat-handshake-server-v1`. It does
  **not** sign a digest. FIPS 204 §5.4 prefers pure ML-DSA and requires an
  application-level pre-hash to provide λ bits of both collision and
  second-preimage strength. For ML-DSA-87, λ is 256, so a conventional digest
  would need at least 512 output bits to preserve the signature scheme's full
  strength.
* **The transcript hash is SHA-384 of those same bytes**, 48 bytes wide. It is
  used in HKDF info, HMAC confirmation, ClientFinish and ServerAccepted, and
  the pending and replay tables; it is not the signed message.

The key schedule first applies HKDF-SHA384-Extract with the fixed, non-secret
salt `qcat-handshake-extract-v1` and the ML-KEM shared secret as input keying
material. This produces a 48-byte handshake PRK. HKDF-SHA384-Expand then derives
separate 32-byte keys with info strings
`qcat-wireguard-psk-v3 || transcript_hash` and
`qcat-handshake-confirm-v3 || transcript_hash`. The extraction salt separates
Quantumcat's handshake schedule from other possible uses of the KEM secret; the
Expand labels separate key purposes and bind both keys to the transcript.
Proofs use HMAC-SHA-384 under the confirmation key over a label followed by the
transcript hash. Labels: `server-finished`, `client-finished`,
`server-accepted`. The raw shared secret and handshake PRK are erased as soon as
practical.

The DERP source must equal the signed client WG key. The client checks the
server identity and transport keys against its paired descriptor. Timestamps
allow ±120 seconds. Authenticated nonces enter a five-minute replay cache.
Exact duplicate ClientHellos receive a cached response without re-encapsulation.
The replay key stays `SHA-384(client_peer_id || client_nonce)` over the resolved
real PeerID, not the blinded tag, so blinding does not widen the replay window.

Pending state expires after 30 seconds, including acknowledgement retry state.
Clients have a 25-second budget and retry once per second. ClientFinish includes
the transcript hash to identify the session. Type 4 is an authenticated
acknowledgement, replacing the design's optional Error message. This handles
lost finishes without premature client peer installation. Repeated finishes
resend the acknowledgement without reinstalling a peer.
Acceptance is committed only after transport installation
succeeds. Installation failure erases the pending keys and acknowledgement state;
repeated finishes cannot turn a failed installation into a successful handshake.

The server installs the peer after ClientFinish verification; the client waits
for ServerAccepted. Legacy Meow packets never authorize a Quantumcat peer.
Failures are silent to unauthenticated senders.

The server queue holds 64 packets. Four continuously refilled token buckets
bound ClientHello work. Each bucket starts full and its burst capacity equals
its per-second rate.

| Operation | Rate |
| --- | --- |
| Hello admission per transport source | 4/second |
| Tag resolution across all sources | 128/second |
| Signature verification across all sources | 64/second |
| New handshakes per authenticated PeerID | 4/second |

After checking framing, field bindings and timestamp, the server checks the
source's available credit. A source already at its limit spends no shared
resolution credit. Admitting a hello charges both the source and global
resolution budgets. Only then may the server create a source entry, evict the
oldest entry if the table is full, or scan the in-memory authorized set. The
scan costs one HMAC-SHA-384 per candidate. A matching tag can proceed to the
shared verification budget, replay and capacity checks, ML-DSA verification,
the per-PeerID budget and encapsulation. Rotating sources still share the
resolution budget and can exhaust it. ClientFinish bypasses the hello budgets.
The server checks the accessed transcript's expiry, source and finish proof
before rechecking authorization.

The server holds at most 256 unfinished handshakes (eight per authenticated
identity across its sources), 19,264 replay entries, 4,096 entries in each of
the source and identity rate tables, and 4,096 installed sessions. Periodic
cleanup erases expired pending secrets and replay entries, and drops idle rate
entries after their buckets have refilled. Packet processing checks the expiry
of accessed pending and replay records without sweeping the tables. An unknown
tag can occupy a bounded source entry. Authorization lookup uses in-memory
pairing data supplied by the application.

Enumeration also makes two authenticated paths linear in the size of the
authorized set: ClientFinish re-checks the resolved PeerID against it, and each
installed session's validity callback re-checks it once per second to honour
revocation. Both are cheap for the small paired sets this protocol targets, but
neither is O(1).

The server defaults to 256 installed sessions per authenticated PeerID.
`qcat serve --max-sessions-per-identity N` accepts 16 through 4096. At that
identity's limit, a new node replaces its least recently installed or renewed
session. Renewals reuse the existing slot. If the server is full and the
identity is below its limit, the server rejects the new node. The handshake
budgets above are independent of the installed session limit.

Installed sessions expire after one hour. Revocation is checked before key
confirmation and during use.
CLI clients renew every 45 minutes with a fresh nonce and ephemeral ML-KEM key,
using the same WireGuard node/discovery keys. The fresh nonce necessarily changes
the blinded peer tag on every renewal, while the reused WireGuard key keeps
renewals linkable for that client's lifetime. The server permits replacement of
an active node's PSK and lease only for the same authenticated PQ identity and
discovery key. Duplicate finishes only resend their acknowledgement; they never
extend a lease or reinstall an older PSK. Revoked identities cannot renew.
Selecting a finish for installation invalidates competing pending transcripts
for the same source (and erases their key material). A second installation for
that source cannot begin while the first is outstanding. Only the surviving
committed transcript may resend its cached acknowledgement.

The server updates the peer's PSK in place before acknowledging. After the
authenticated acknowledgement, the client installs the fresh PSK and requests
a WireGuard handshake on outbound traffic. `Renew` returns at that point.
Immediate traffic can still use an existing send key, and a delayed or lost
handshake can extend its use. Old receive keys may remain valid after a new
send key is active. See DESIGN §22.6 for the recovery guarantee.

The existing node addresses, routes, netstack, and TCP/UDP sockets survive
renewal. Failed client attempts retry after five seconds with no process-lifetime
deadline. Both endpoints require renewal support.

## Swift helper

Inherited stdin/stdout carry a big-endian uint32 length, one operation byte,
and payload (maximum 32768 bytes). Replies use the same framing with a status
byte (0 success, 1 error) and result. Errors are bounded UTF-8 text.

| Operation | Input | Result |
| --- | --- | --- |
| 1 GenerateIdentity | empty | opaque dataRepresentation |
| 2 LoadIdentity | dataRepresentation | empty |
| 3 GetIdentityPublicKey | empty | public key |
| 4 Sign | uint8 context length, context, message | signature |
| 5 GenerateEphemeralKEM | empty | empty |
| 6 GetKEMPublicKey | empty | public key |
| 7 Decapsulate | ciphertext | shared secret |
| 8 DestroyKEM | empty | empty |
| 9 Capabilities | empty | capability text |

Each handshake generates a fresh ephemeral key in a dedicated KEM helper.
Decapsulation discards the key. On handshake cleanup qcat asks the helper to
erase any remaining key before reusing its process for a later renewal. If
cleanup fails, qcat terminates the process. Concurrent handshakes use
separate helpers. Persistent identity storage contains
only Apple's opaque representation, in a mode-0600 file. There is no operation
to export a Secure Enclave private key and no network listener.

## Published UDP services

`serve --udp PORT=HOST:PORT` exposes an operator-selected destination to paired
clients. The destination is never taken from a datagram. Each local sender
IP:port gets a distinct connected tunnel UDP socket.

Application datagrams are framed **inside WireGuard**, using the published UDP
port. This accommodates messages larger than Tailcat's 1232-byte payload limit;
it does not add encryption or reliability. Raw packets from another Tailcat
application are not this service protocol.

Each fragment has a 16-byte header:

| Field | Bytes |
| --- | --- |
| ASCII `QUD1` (includes framing version) | 4 |
| Datagram ID, big-endian uint64 | 8 |
| Original payload length, big-endian uint16 | 2 |
| Zero-based fragment index, big-endian uint16 | 2 |

Fragments carry up to 1056 payload bytes, so a frame is at most 1072 bytes.
All non-final fragments have exactly 1056 bytes; the final one contains exactly
the remaining length. Empty datagrams use index 0 with no payload. IDs begin
at a random 64-bit value per socket and increment per datagram. Original
payloads are limited to 65,507 bytes (at most 63 fragments).

This conservatively caps each direct-path encrypted IPv6 packet at 1200 bytes:
40 outer IPv6 + 8 outer UDP + 32 WireGuard header/tag + 1120 padded inner packet.
The inner packet contains 40 IPv6 + 8 UDP + up to 1072 framing/payload bytes.
WireGuard pads to 16-byte boundaries; the 1120-byte budget is already aligned.
Normal outer IPv4 packets are smaller. This budget covers the forwarded UDP
data path, not TCP services, network-layer extensions, or DERP/TLS stream packets.

Reassembly stores only received fragment payloads; the full output buffer is
allocated only on completion. Reassembly is per socket, handles out-of-order fragments, and ignores duplicate
fragments of incomplete datagrams. At most eight incomplete datagrams are
retained per flow. Entries have a fixed two-second deadline checked on incoming
frames; the oldest entry is evicted when capacity is reached. Idle-flow shutdown
also releases reassembly state. Invalid versions, sizes, indices, and trailing
data are dropped before allocating an assembly.

There are no acknowledgements or retries. Missing fragments cause loss of that
datagram, never delivery of a partial message. Complete duplicate datagrams may
still be delivered; the application owns replay handling. This framing does not
change the bootstrap or WireGuard protocol.

Completed handshake acknowledgement retries do not consume the 256 unfinished
handshake slots or the eight unfinished handshakes per identity. At most 2,048
completed retry records are retained; the oldest is evicted on overflow.
