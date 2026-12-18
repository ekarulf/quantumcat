# Quantumcat

Repository: `github.com/ekarulf/quantumcat`
CLI: `qcat`

## 1. Overview

Quantumcat is a small, control-plane-free, point-to-point VPN built on Tailscale's open-source data-plane components.

It reuses:

* WireGuard for the encrypted tunnel
* Tailscale `magicsock` for UDP transport and NAT traversal
* DERP for rendezvous and relay fallback
* Tailscale/gVisor netstack where useful
* Apple's Secure Enclave for hardware-backed post-quantum client identity and ephemeral key establishment
* ML-DSA-87 for post-quantum device authentication, always pure (never pre-hashed)
* ML-KEM-1024 for post-quantum session-secret establishment
* SHA-384 for the transcript digest, HKDF and HMAC key confirmation
* SHA-512/256 for stable PeerIDs, frozen independently of the wire suite

Quantumcat should remain philosophically close to Tailcat:

> No Tailscale control plane, no account, no PKI service, no centralized coordination database, and no requirement for an inbound public port.

Tailcat already demonstrates that WireGuard, `magicsock`, DERP, and gVisor netstack can be assembled into a control-plane-free peer-to-peer transport. Tailcat initially connects through DERP and upgrades to direct UDP when NAT traversal succeeds.

Quantumcat changes the **peer authentication and WireGuard PSK bootstrap**.

---

# 2. Goals

Quantumcat v1 should provide:

1. Point-to-point private networking.
2. No Tailscale account or coordination server.
3. No shared bearer secret embedded in an address.
4. Hardware-backed identity on supported Apple clients.
5. Post-quantum authentication.
6. Post-quantum protection for recorded WireGuard traffic.
7. Fresh key material for every connection.
8. Direct UDP connectivity whenever possible.
9. DERP fallback when direct connectivity is impossible.
10. No inbound port-forwarding requirement.
11. Per-device authorization and revocation.
12. A small protocol surface.
13. A mostly-Go implementation.
14. No custom packet-encryption protocol.
15. No custom VPN cryptography beyond a small authenticated key-bootstrap protocol.

The project should prefer existing cryptographic constructions and libraries rather than implementing primitives.

---

# 3. Non-goals

Quantumcat v1 is **not**:

* a replacement for the full Tailscale control plane
* a multi-user identity provider
* an OAuth/OIDC system
* a certificate authority
* a general mesh-management service
* an ACL engine
* a DNS service
* an exit-node management platform
* an enterprise device-management system
* a new WireGuard protocol
* a new encryption algorithm

The initial design should optimize for:

```text
one trusted device <--> one trusted server
```

Multiple authorized clients may connect to one server, but arbitrary transitive mesh routing is not required for v1.

The architecture should not prevent adding mesh functionality later.

---

# 4. Why not use stock Tailcat authentication?

Tailcat already provides almost all of the desired networking substrate.

Its current connection descriptor can contain:

* server WireGuard public key
* server discovery public key
* DERP information
* a 256-bit WireGuard preshared key

The PSK makes the Tailcat address itself a bearer capability. Tailcat explicitly warns that an address containing the PSK must be treated as secret. Tailcat also supports explicit allowed client node keys when an address is public.

Quantumcat should instead separate:

```text
reachability information
```

from:

```text
authorization
```

A Quantumcat endpoint descriptor may safely contain public information.

Possession of the descriptor must not grant access.

---

# 5. High-level architecture

```text
                         DERP
                     rendezvous/relay
                         /     \
                        /       \
                       /         \
              ┌───────▼───┐   ┌─▼─────────┐
              │   Client  │   │   Server   │
              │           │   │            │
              │ magicsock │   │ magicsock  │
              └─────┬─────┘   └────┬───────┘
                    │              │
                    └──── UDP ─────┘
                         direct
                       when possible

                           │
                           │
                      WireGuard
                           │
                    ML-KEM-derived
                         PSK
```

The networking path remains standard WireGuard over `magicsock`.

Quantumcat adds a bootstrap protocol before installing the WireGuard peer.

---

# 6. Cryptographic design

## 6.1 Long-lived identity

Each Quantumcat peer has a long-lived ML-DSA-87 identity.

On supported Apple devices:

```text
Secure Enclave
     │
     └── ML-DSA-87 private identity key
```

The private identity key never leaves the Secure Enclave.

The public identity key is the Quantumcat device identity.

Apple exposes `SecureEnclave.MLDSA87.PrivateKey`, including signing and persistent `dataRepresentation` support.

On Linux or platforms without a Secure Enclave, use a software ML-DSA-87 key with strict filesystem permissions.

Use Go's `crypto/mldsa` implementation with the ML-DSA-87 parameter set. New
software identities persist the standard library's 32-byte seed encoding.

### Identity ID

Define:

```text
PeerID = SHA-512/256(
    "qcat-peer-v1" ||
    canonical_ml_dsa_87_public_key
)
```

Display the ID in a human-friendly encoding such as:

```text
qpeer:7CJ3-2FPG-...
```

Internally retain all 32 bytes.

This PeerID derivation is frozen independently of the wire-protocol version.
Protocol-suite upgrades do not change an identity's PeerID.

Do not use a truncated identifier as the authorization key.

### PeerID is local, not a wire identifier

The PeerID stays the stable local identifier for pairing, authorization,
revocation, configuration and human-readable fingerprints. That stability is
exactly what makes it unsuitable for transmission: the bootstrap travels through
DERP before WireGuard exists, so a raw PeerID in ClientHello would hand the DERP
operator a long-lived pseudonym linking every instance of a client.

ClientHello therefore carries a per-handshake **blinded peer tag** instead:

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

The nonce is already fresh random 32 bytes per bootstrap and per renewal, so:

```text
PeerID = P

nonce N1 -> T1
nonce N2 -> T2
nonce N3 -> T3
```

See §22.8 for what this does and does not protect, and PROTOCOL.md for the exact
wire definition and the server's resolution procedure.

---

# 7. Per-connection ML-KEM key

For every new connection, the client creates a **fresh ML-KEM-1024 keypair**.

On supported Apple devices:

```text
SecureEnclave.MLKEM1024.PrivateKey
```

The private key exists only for this connection.

Apple exposes hardware-backed ML-KEM-1024 generation and decapsulation through CryptoKit.

Although Apple does not expose Secure Enclave ML-KEM through the `OneTimePrivateKey` API, a normal Secure Enclave ML-KEM private key can still be generated for a single connection and discarded after use. Apple explicitly documents the Secure Enclave variant as the persistent/hardware-backed ML-KEM API.

This provides the PQ session secret.

---

# 8. Why use both ML-DSA and ML-KEM?

The two algorithms have separate responsibilities.

```text
ML-DSA-87
    │
    └── "Which device is this?"

ML-KEM-1024
    │
    └── "What fresh secret protects this connection?"

WireGuard
    │
    └── "How are packets transported securely?"
```

This is preferable to treating an ML-KEM public key itself as a permanent identity.

Signatures provide explicit authentication.

KEM provides session secrecy.

WireGuard remains responsible for packet protection, replay handling, counters, rekeying, and transport encryption.

---

# 9. Forward secrecy

The ML-KEM key generated by the client is ephemeral.

Connection:

```text
generate ephemeral ML-KEM-1024 key
             │
             ▼
      perform encapsulation
             │
             ▼
        derive WG PSK
             │
             ▼
destroy ephemeral KEM private key
```

After the private key is destroyed, later compromise of the client's persistent ML-DSA identity key does not reveal the old ML-KEM secret.

Therefore recorded historical WireGuard sessions remain protected from later compromise of the signing identity.

This is an important design invariant.

---

# 10. WireGuard keys

Do not modify WireGuard.

Quantumcat should use normal Tailscale/WireGuard node keys.

For the initial implementation:

### Server

The server may retain a stable WireGuard node key because Tailcat/DERP reachability is keyed around the server's node identity.

### Client

Generate an ephemeral WireGuard node key for each process invocation or connection.

The ML-DSA handshake binds the WireGuard keys to the authenticated Quantumcat identities.

The security model therefore does **not** rely solely on the classical WireGuard public keys.

---

# 11. WireGuard PSK

WireGuard has an existing 256-bit preshared-key input.

Quantumcat should place the ML-KEM-derived secret there.

Conceptually:

```text
ML-KEM-1024 shared secret
            │
            ▼
       labeled HKDF
            │
            ▼
        32-byte PSK
            │
            ▼
         WireGuard
```

Do not patch the WireGuard handshake.

Do not insert ML-KEM directly into WireGuard packets.

This keeps Quantumcat's changes outside WireGuard itself.

---

# 12. Handshake

Initial authentication uses the same DERP bootstrap path that Tailcat uses for
`Meow`/`Meowed`. The [renewal design](#renewal-availability-decision) reuses
the signed exchange once an authenticated WireGuard tunnel exists.

Tailcat's current discovery message carries the client's node public key and discovery public key, after which the server adds the peer to WireGuard.

Quantumcat changes that sequence so that the server **does not add the WireGuard peer until PQ authentication completes**.

---

# 13. ClientHello

The client generates:

```text
client_nonce       = random 32 bytes
client_wg_key      = fresh WireGuard node key
client_disco_key   = fresh/derived discovery key
client_kem_key     = fresh Secure Enclave ML-KEM-1024 key
```

Then construct:

```text
ClientHello {
    magic
    version

    client_peer_tag

    client_wg_public
    client_disco_public

    client_nonce

    server_peer_id

    reserved            (32 zero bytes)

    timestamp

    client_mlkem_public

    signature
}
```

The signature is ML-DSA-87 over a canonical encoding of all fields except `signature`.

Use an explicit signature context:

```text
"qcat-handshake-client-v1"
```

Where supported by the implementation.

The signature binds:

* the client identity
* the transmitted blinded peer tag
* the target server identity
* the ephemeral KEM key
* the WireGuard key
* the discovery key
* the connection nonce
* protocol version
* handshake freshness
* the reserved bytes, so a v1 server cannot be talked into ignoring extensions

An intercepted ClientHello cannot be repurposed toward another server.

---

# 14. Server processing

On receiving ClientHello:

```text
1. Check fixed magic.
2. Check protocol version.
3. Check total packet size.
4. Parse with bounded allocations.
5. Check the cheap field bindings: the transport source equals the signed WG key,
   the discovery key is non-zero, server_peer_id names this server, and the
   reserved bytes are zero.
6. Check timestamp/freshness.
7. Check source credit, then charge the global resolution budget before
   recording the source debit or creating or evicting a source entry.
8. Resolve client_peer_tag to an authorized PeerID.
9. Reject unresolvable tags.
10. Charge the shared verification budget.
11. Check the replay cache, then the pending and replay capacity limits.
12. Verify ML-DSA-87 signature.
13. Apply per-PeerID rate limiting.
14. Only then perform ML-KEM encapsulation.
```

This order is intentional.

An unauthenticated Internet/DERP sender should not be able to induce expensive post-quantum work beyond a signature verification.

Blinded tag resolution costs one HMAC-SHA-384 per candidate in the in-memory
authorized set. Resolution admits up to four hellos per second per source and
128 per second across all sources, with matching initial burst capacities.
Checking the source allowance first preserves shared credit when an existing
source exceeds its quota. The global check bounds scans, source allocations
and oldest-entry evictions even as source keys change. The separate shared
signature-verification budget admits only resolvable tags. The per-PeerID
budget is charged after signature verification.

Comparisons use a constant-time equality check, and resolution never touches the
filesystem: authorization state is reloaded into memory out of band.

Enumeration is not confined to the ClientHello path. Because authorization became
a single enumerable set rather than an indexed lookup, the revocation checks scan
it too: ClientFinish re-checks the resolved PeerID, and every installed session's
validity callback re-checks it once per second. Both are linear in the size of the
authorized set. That is a deliberate trade — one interface means the resolution
index and the revocation authority cannot drift apart — and it is negligible for
the handful of paired devices a point-to-point VPN has. A deployment that grows a
large authorized set should bound it rather than assume these checks stay free.

The server must **not configure WireGuard yet**.

---

# 15. Server encapsulation

Once ClientHello is authenticated, the server performs:

```text
(shared_secret, kem_ciphertext) =
    MLKEM1024.Encapsulate(client_mlkem_public)
```

Use Go's `crypto/mlkem` ML-KEM-1024 implementation.

Generate:

```text
server_nonce = random 32 bytes
```

Build the canonical transcript bytes, then compute the transcript hash.

---

# 16. Transcript

Canonical transcript:

```text
TranscriptV1 =
    protocol_version ||
    server_peer_id ||
    server_wg_public ||
    server_disco_public ||
    server_nonce ||
    kem_ciphertext ||
    complete_unsigned_client_hello
```

The canonical transcript bytes are:

```text
transcript_bytes =
    "qcat-transcript-v1" ||
    CanonicalEncode(TranscriptV1)
```

Hash:

```text
transcript_hash =
    SHA-384(transcript_bytes)
```

These values have separate consumers:

| Value | Width | Consumed by |
| --- | --- | --- |
| `transcript_bytes` | 3483 | the server's pure ML-DSA-87 signature only |
| `transcript_hash` | 48 | HKDF info, HMAC confirmation, ClientFinish and ServerAccepted payloads, pending and replay keys |

The server signs the canonical bytes rather than their digest. FIPS 204 §5.4
prefers pure ML-DSA and requires an application-level digest to provide at
least λ bits of both collision and second-preimage strength. For ML-DSA-87,
λ is 256, so preserving its full strength with a conventional hash digest
would require at least 512 output bits. SHA-384 remains the transcript digest
for the separate key-schedule, confirmation and session-state uses above.

Never concatenate variable-length fields without explicit lengths or canonical serialization.

Recommended serialization:

```text
CBOR deterministic encoding
```

or a manually specified fixed binary encoding.

Do not use JSON for the wire protocol.

---

# 17. PSK derivation

ML-KEM produces a shared secret.

Derive:

```text
handshake_prk = HKDF-SHA384-Extract(
    salt = "qcat-handshake-extract-v1",
    IKM = mlkem_shared_secret
)

wireguard_psk = HKDF-SHA384-Expand(
    handshake_prk,
    "qcat-wireguard-psk-v3" || transcript_hash,
    32
)

handshake_key = HKDF-SHA384-Expand(
    handshake_prk,
    "qcat-handshake-confirm-v3" || transcript_hash,
    32
)
```

The fixed, non-secret salt gives Quantumcat's handshake schedule its own
extraction domain. Extract first normalizes the ML-KEM output into a 48-byte
SHA-384 pseudorandom key; the distinct Expand labels then separate the two
purposes and bind both keys to the canonical transcript.

Erase the raw ML-KEM shared secret and `handshake_prk` as soon as practical.

The 32-byte `wireguard_psk` becomes the WireGuard preshared key.

---

# 18. ServerHello

Server returns:

```text
ServerHello {
    version

    server_peer_id

    server_wg_public
    server_disco_public

    server_nonce

    kem_ciphertext

    server_signature

    server_proof
}
```

`server_signature` is a pure ML-DSA-87 signature over `transcript_bytes` — the
canonical transcript itself, not `transcript_hash`.

Use context:

```text
"qcat-handshake-server-v1"
```

`server_proof` is:

```text
HMAC-SHA384(
    handshake_key,
    "server-finished" || transcript_hash
)
```

The signature authenticates the server identity.

The HMAC proves that the server possesses the ML-KEM-generated shared secret.

---

# 19. Client processing

The client:

```text
1. Verify server_peer_id matches configured peer.
2. Rebuild transcript_bytes from the received ServerHello and its own hello.
3. Verify the pure ML-DSA-87 server signature over transcript_bytes.
4. Send kem_ciphertext to Secure Enclave ML-KEM decapsulation.
5. Receive shared secret.
6. Compute transcript_hash = SHA-384(transcript_bytes).
7. Derive wireguard_psk.
8. Derive handshake_key.
9. Verify server_proof.
```

Only after all checks pass may the client configure its WireGuard peer.

---

# 20. ClientFinish

The client sends:

```text
ClientFinish {
    transcript_hash
    client_proof
}
```

where:

```text
client_proof =
    HMAC-SHA384(
        handshake_key,
        "client-finished" || transcript_hash
    )
```

The server verifies the proof.

Only then does the server add the client to its WireGuard peer configuration.

This gives explicit mutual key confirmation.

---

# 21. Final connection sequence

```text
Client                                      Server
  │                                            │
  │ generate ephemeral:                       │
  │ - WireGuard key                           │
  │ - ML-KEM-1024 key in Secure Enclave       │
  │                                            │
  │ ML-DSA signed ClientHello                 │
  ├───────────────────────────────────────────►│
  │                                            │
  │                           check freshness  │
  │                           check budgets    │
  │                           resolve peer tag │
  │                           verify ML-DSA   │
  │                                            │
  │                           encapsulate to  │
  │                           ephemeral KEM   │
  │                                            │
  │             ServerHello + KEM ct          │
  │             + ML-DSA signature            │
  │             + key confirmation            │
  │◄───────────────────────────────────────────┤
  │                                            │
  │ verify server signature                   │
  │ Secure Enclave decapsulates               │
  │ derive WG PSK and verify server proof     │
  │                                            │
  │ ClientFinish                              │
  ├───────────────────────────────────────────►│
  │                                            │
  │             verify proof and install PSK   │
  │             ServerAccepted                 │
  │◄───────────────────────────────────────────┤
  │ verify acknowledgement and install PSK    │
  │                                            │
  │════════════ WireGuard handshake ══════════│
  │                                            │
  │════════ encrypted IP traffic ═════════════│
  │                                            │
  │       magicsock attempts direct UDP        │
  │       DERP remains fallback                │
```

## Renewal availability decision

After 45 minutes clients renew the post-quantum preshared key and the
one-hour lease. A direct route makes the live WireGuard tunnel the first
choice. DERP carries initial bootstrap and remains available for older
peers and recovery. Neither application traffic nor successful TSMP probes
extend the lease. WireGuard still rotates its own traffic keys independently.
The [wire rules](PROTOCOL.md#renewal-over-socks5) preserve the
signed transcript, key schedule and pairing format.

The client opens a short TCP connection to the paired server's tunnel IPv6
address on port 1 and requests SOCKS5 `CONNECT rekey.qcat.invalid:1`. The
server handles this virtual destination locally on the accepted stream.
TCP segments the 6,403-byte ClientHello and 6,379-byte ServerHello.
Reusing the existing SOCKS listener adds two round trips and requires no
additional listening port, DNS lookup or outbound proxy connection.

### Client transport

* **CLI.** Dial TCP port 1 through the existing Tailcat userspace stack.
* **iOS and macOS packet tunnels.** Once the peer's IPv6 route is installed
  and packet forwarding is running, open an `NWConnection` to that peer's
  literal tunnel address. Set [`NWParameters.requiredInterface`](https://developer.apple.com/documentation/network/nwparameters/requiredinterface)
  to `NEPacketTunnelProvider.virtualInterface`.
  If the interface or route is unavailable, skip this dial. Never let it
  fall through to the physical network. The OS allocates source ports for
  both app and renewal sockets, so gVisor cannot independently claim the
  same TCP connection. Keep public Tailcat dialing disabled in packet mode.

Use a cancellable, asynchronous Swift–Go bridge for the Apple stream. The
provider's control queue must keep forwarding the very packets that carry
renewal. Closing a session must unblock pending I/O without waiting for that
queue. Keep the handshake, trust checks, retries and PSK installation in
the shared Go code. Ignore callbacks from a replaced session.

### Recovery

Treat the current direct route as a hint. The tunnel can switch to a relay
during the exchange, and magicsock may still try to reconnect to DERP.
Keep a working tunnel eligible for retries when DERP fails. If renewal
times out, probe the encrypted path and preserve it while it still works.
After renewal, verify the data path before reporting recovery.

The server installs the new PSK first. If the acknowledgement is lost, the
client can resend the same finish over either path. If the old traffic keys
expire while the peers have different PSKs, the tunnel cannot carry its own
recovery. Use DERP to recover the acknowledgement while valid or start a
fresh authenticated exchange. After lease expiry, a new admission requires
bootstrap. Existing application connections may then need to reconnect.

The [integration tests](docs/direct-rekey.md) cover in-tunnel renewal,
a lost acknowledgement and continuity through a relay outage. The Apple
bridge test uses native TCP on loopback. Checking the interface binding
requires a signed packet tunnel.

Relay policy governs forwarding. An existing direct pair can continue
renewing if qrelay stops forwarding for that server. Revoke a paired
client on the server itself. A healthy direct renewal does not test whether
the backup relay path works.

---

# 22. Security properties

## 22.1 No bearer-secret endpoint address

The connection descriptor contains public routing information only.

Publishing it does not authorize a connection.

---

## 22.2 Hardware-backed client identity

On Apple hardware, the persistent ML-DSA private key lives in the Secure Enclave.

Malware which can read normal files should not obtain the raw identity key.

---

## 22.3 Hardware-backed ephemeral PQ secret

On Apple hardware, the ML-KEM-1024 decapsulation private key also lives in the Secure Enclave.

---

## 22.4 Post-quantum authentication

Client and server identity authentication uses ML-DSA-87 rather than P-256, Ed25519, RSA, or another classical signature scheme.

---

## 22.5 Post-quantum recorded-traffic protection

The WireGuard PSK depends on an ML-KEM-1024 shared secret.

An attacker recording WireGuard traffic and later obtaining a cryptographically relevant quantum computer cannot recover the PSK merely by attacking WireGuard's X25519 exchange.

---

## 22.6 PQ forward secrecy and renewal recovery

Because the ML-KEM client private key is freshly generated for the connection and destroyed afterwards, later compromise of the persistent device identity key does not reveal previous session PSKs.

Each renewal generates another independent ephemeral ML-KEM key. If an attacker
captures normal process memory and current session keys, then loses access
before a later renewal begins, the fresh ML-KEM shared secret makes the renewed
PSK independent of the captured state. On success, `Renew` has installed the
fresh PSK and requested a WireGuard handshake. The first outbound application
packet after return can still use an existing send key. A delayed or lost
handshake can extend that period.

For each direction, the earlier snapshot ceases to reveal traffic encrypted
with keys derived from the fresh PSK. WireGuard may continue to accept packets
under an older receive key during the transition. The API reports neither the
active traffic-key generation nor when old receive keys retire. A later
handshake timestamp or a successful probe cannot establish either event.

This is recovery from an ended snapshot or offline compromise, not protection
from continuing endpoint control. An attacker that remains able to execute in
`qcat`, inspect newly derived keys, invoke `qcat-se`, alter installation, or
suppress renewal can continue following or controlling the tunnel. The Secure
Enclave reduces private-key extraction and normal-process exposure; it does not
make an actively compromised endpoint trustworthy. Compromise of an ML-DSA
identity key can also authorize future impersonation and is not repaired by
renewal.

---

## 22.7 Classical + PQ defense in depth

The resulting WireGuard session depends on:

```text
WireGuard X25519
       +
ML-KEM-1024 PSK
```

A failure of ML-KEM does not remove WireGuard's normal security.

A future quantum break of X25519 does not remove the ML-KEM-derived PSK.

---

## 22.8 Bootstrap identity unlinkability

The bootstrap is relayed through DERP before WireGuard exists, so its packets are
authenticated but not encrypted end to end. The DERP operator reads them.

Quantumcat avoids transmitting a stable long-lived client PQ identifier during
bootstrap. A per-handshake tag derived from the fresh nonce and PeerID prevents
passive observers who do not already know the client's identity from trivially
correlating separate client instances. WireGuard routing keys still permit
correlation within a running client's lifetime.

Precisely:

1. `PeerID` remains the stable local identifier derived from the ML-DSA public
   key. Pairing, authorization, revocation and configuration are unchanged.
2. Raw client PeerIDs are no longer transmitted in ClientHello.
3. The client sends a nonce-blinded peer tag in that field instead.
4. The tag is **not** an authentication mechanism. Presenting a resolvable tag
   grants nothing.
5. The ML-DSA-87 signature remains authoritative for client authentication, and
   the server still resolves the real PeerID before accepting anything.
6. The construction provides unlinkability only against observers who do not
   already know the client's PeerID or ML-DSA public key. The nonce is public, so
   a holder of a candidate identity — anyone with the client's `.qpeer`
   descriptor, including the server itself — can recompute and test the tag.
   There is no key stretching: testing a candidate costs one HMAC-SHA-384, so an
   observer can test millions per second per core. The anonymity set is whatever
   set of identities the observer cannot rule out, and for a point-to-point VPN
   with a handful of paired devices that set is small.
7. The property is not retroactive. A stored `(nonce, tag)` pair stays testable
   forever, so an observer who archives bootstrap traffic today and learns the
   PeerID later — from a shared descriptor, a peer-list disclosure or a server
   compromise — can link those past captures then. §23 explicitly assumes
   attackers archive traffic for future cryptanalysis. The guarantee is "a relay
   that never learns your PeerID cannot link you", not "cannot link you ever".
8. The client WireGuard node key is the DERP routing identity and is reused for
   the lifetime of a running Quantumcat client, so it still permits correlation
   over that lifetime.
9. Renewals deliberately remain linkable within that lifetime: they reuse the
   WireGuard and discovery keys on purpose so the tunnel survives rekeying.
10. Restarting or recreating the client produces a fresh WireGuard node identity.
    Blinding the PeerID is therefore what removes the remaining protocol-level
    link across client processes. "Protocol-level" is load-bearing: see the note
    on source addresses below.

This is unlinkability of a long-lived identifier, not anonymity. It is not
traffic analysis resistance, and it does not hide that a client is speaking
Quantumcat or which server it is speaking to.

**This property sits outside the §23 threat model rather than inside it.** §23
assumes an attacker may know authorized PeerIDs; against exactly that attacker
blinding buys nothing, because knowing a candidate PeerID is what defeats it. The
rest of this document's guarantees — authentication, session secrecy, replay and
downgrade resistance — hold against the full §23 adversary and do not depend on
blinding. Blinding defends against a strictly weaker observer: a relay operator
who sees every packet but has not been given, and cannot guess, the client's
identity. It is a metadata-hygiene improvement, not a security boundary, and
nothing else in the design rests on it.

### Residual bootstrap metadata

These were reviewed alongside the blinded-PeerID change and deliberately left
alone; each is a separate change with its own risk.

* **Source address (the largest one, and outside the protocol).** DERP terminates
  the client's TLS connection, so the relay sees its source IP and port. For most
  deployments the IP is a *more* stable cross-process identifier than the PeerID
  ever was: it survives client restarts, which the blinded tag and the fresh
  WireGuard node key do not. Nothing in this protocol can address that — it needs
  a network-level tool such as a VPN, Tor or a shared egress. This is the reason
  point 10 above is careful to say "protocol-level", and readers should not treat
  blinding as meaningful cross-lifetime unlinkability unless the source address is
  also handled.

* **Server PeerID on the wire.** ClientHello and ServerHello both carry it in
  clear, and the two copies are *not* equivalent. ServerHello's copy is genuinely
  redundant: the canonical transcript already contains `ID(server_public)` as a
  value both sides compute locally, so the server's signature binds the server
  identity whether or not the field is transmitted, and the client's field
  comparison is only an early-out. ClientHello's copy is load-bearing: it is the
  sole reason the *client's* signature names its intended server. Removing it
  outright would let an intercepted ClientHello be replayed to any other server
  that authorizes the same client. It could only be dropped by having the server
  reconstruct the signed preimage from its own identity, which preserves the
  binding but gives up the property that the signed bytes are exactly the
  transmitted bytes. Both fields are therefore retained: the privacy gain is
  essentially nil, because DERP routes by the server's node key and so already
  knows precisely which server a client is reaching, and the server's descriptor
  is public by design.
* **Server transport keys in ServerHello.** DERP necessarily knows the server's
  node key in order to route to it, so retransmitting it leaks nothing new. The
  fields stay because they are transcript- and downgrade-bound: the client checks
  them against its paired descriptor.
* **Client discovery key.** It is derived deterministically from the client's
  WireGuard node private key, which DERP already sees as the routing identity, so
  it carries exactly zero correlation information beyond that key rather than
  merely a little. Deferring or binding it later would mean changing
  Tailcat/magicsock semantics for no privacy gain at all.
* **Protocol fingerprinting.** A DERP operator can recognize explicit
  bootstrap and renewal frames by the ASCII `QCAT` prefix, a 6403-byte
  ClientHello, a 6379-byte ServerHello and small finish/acknowledgement
  frames. The in-tunnel exchange encrypts those frames inside
  WireGuard. A relay carrying that traffic can still observe sizes and timing.
  No padding or obfuscation is added. Fingerprint resistance is a substantially
  different goal from identity unlinkability and would need its own design.
* **Full privacy envelope (future, not implemented).** A later version could
  encrypt the identity-bearing bootstrap fields under a client-ephemeral /
  server-static DH layer or a PQ server KEM key. That would subsume the blinded
  tag. It is out of scope here, and if it is ever added it should be treated as
  privacy protection only: ML-DSA authentication and ML-KEM session security must
  stay independently sound rather than depending on the envelope.

---

# 23. Threat model

Assume attackers may:

* know the server's Quantumcat address
* connect to public DERP servers
* know authorized PeerIDs
* observe DERP traffic
* observe all Internet traffic
* replay bootstrap messages
* inject arbitrary bootstrap packets
* scan continuously
* possess large amounts of commodity compute
* archive traffic for future cryptanalysis

Do not assume DERP is trusted for confidentiality or authentication.

The security protocol must remain end-to-end.

---

# 24. Out of scope threats

v1 does not attempt to defend against:

* compromise of the running endpoint OS while the tunnel is active
* malicious kernel/root on the endpoint
* physical attacks defeating the Secure Enclave
* vulnerabilities in WireGuard itself
* vulnerabilities in Apple's Secure Enclave implementation
* compromise of both endpoints while session secrets are resident in memory

---

# 25. Replay resistance

ClientHello contains:

```text
timestamp
client_nonce
target server identity
```

Server should accept a narrow window, initially:

```text
±120 seconds
```

Maintain a short in-memory replay cache:

```text
SHA384(client_peer_id || client_nonce)
```

for approximately five minutes.

This key uses the **real** PeerID the server resolved from the blinded tag, not
the tag itself. The tag commits to both the nonce and the identity, so keying on
it would detect the same duplicates; the reason to prefer the resolved PeerID is
that it defines the replay window in terms of the authenticated identity rather
than the wire encoding, so a later change to the tag construction cannot quietly
change replay behaviour.

Duplicate ClientHello messages should receive either:

```text
same cached response
```

or:

```text
silent drop
```

Do not perform another encapsulation for a duplicate.

---

# 26. Denial-of-service handling

All handshake messages must have hard size limits.

Processing order:

```text
cheap length checks
        ↓
version check
        ↓
field/source binding checks
        ↓
timestamp check
        ↓
check source credit
        ↓
shared resolution budget, then record source debit
        ↓
blinded tag -> authorized PeerID
        ↓
shared verification budget
        ↓
replay cache and capacity checks
        ↓
ML-DSA verification
        ↓
per-PeerID rate limit
        ↓
ML-KEM encapsulation
```

Never perform:

* filesystem writes
* external network calls
* cloud API calls
* ML-KEM encapsulation
* WireGuard configuration

for unknown peers.

ClientFinish uses its transcript hash for direct lookup and validates its
expiry, source and proof before authorization. It uses neither global hello
budget. Periodic bootstrap cleanup owns full expiry of the pending, replay and
rate tables. Individual packet handlers check the records they use.

Do not trust an IP address alone because DERP may hide the original path.

---

# 27. No KMS dependency

The earlier KMS concept is intentionally **not** part of Quantumcat.

Quantumcat should establish sessions without:

* AWS credentials
* KMS
* cloud API calls
* cloud authorization
* per-connection billing
* cloud availability dependency

That design remains useful for a separate TCP gate, but it is unnecessary for this VPN.

---

# 28. Endpoint descriptor

Define a public Quantumcat endpoint descriptor.

Example logical structure:

```text
Endpoint {
    version

    server_peer_id

    server_identity_public_key

    server_wireguard_public_key
    server_disco_public_key

    derp_region
    optional_derp_map
}
```

Because ML-DSA public keys are large, the short human token should preferably contain:

```text
server_peer_id
server WG key
server disco key
DERP information
```

and obtain the full server ML-DSA public key from a local peer configuration established during pairing.

Do not put the entire ML-DSA public key into every short connection token.

---

# 29. Pairing

Pairing is out-of-band.

Provide:

```bash
qcat identity show
```

Output:

```text
Peer: macbook
PeerID: qpeer:...
ML-DSA-87: ...
```

Server:

```bash
qcat peer add macbook ./macbook.qpeer
```

Client:

```bash
qcat peer add outpost ./outpost.qpeer
```

A `.qpeer` file should be a public descriptor.

Suggested contents:

```text
version
name
peer_id
ml_dsa_87_public_key
optional endpoint/rendezvous information
```

It contains no secret.

Later convenience mechanisms may include:

```text
qcat peer export --qr
qcat peer scan
```

but QR pairing is not required for v1.

---

# 30. Configuration layout

Suggested:

```text
~/.config/qcat/
    config.toml

    identities/
        default.ref

    peers/
        outpost.qpeer
        macbook.qpeer
```

Server:

```text
/etc/qcat/
    config.toml
    identity.key
    peers/
```

On macOS, `identity.ref` stores only the Secure Enclave key representation/reference required to reopen the key.

Apple exposes `dataRepresentation` and a corresponding initializer for Secure Enclave ML-KEM private keys.

Protect this representation using Keychain or filesystem permissions as appropriate, but do not treat it as equivalent to an exportable raw private key.

---

# 31. macOS Secure Enclave architecture

Keep the main application in Go.

Do not rewrite networking in Swift.

Use:

```text
qcat
 │
 ├── Go
 │    ├── protocol
 │    ├── magicsock
 │    ├── WireGuard
 │    ├── DERP
 │    ├── routing
 │    └── CLI
 │
 └── qcat-se
      └── Swift
           └── CryptoKit
                └── Secure Enclave
```

For v1, prefer a small **Swift helper process** rather than relying on unstable Swift-to-C export attributes.

The helper communicates only over inherited stdin/stdout or an inherited Unix socket.

Do not expose a network listener.

---

# 32. `qcat-se` interface

Use a small framed binary protocol.

Operations:

```text
GenerateIdentity
LoadIdentity
GetIdentityPublicKey
Sign

GenerateEphemeralKEM
GetKEMPublicKey
Decapsulate
DestroyKEM
Capabilities
```

Example conceptual requests:

```text
CapabilitiesRequest {}
```

returns:

```text
CapabilitiesResponse {
    secure_enclave: true
    ml_dsa_87: true
    ml_kem_1024: true
}
```

Generate identity:

```text
GenerateIdentityRequest {
    label
}
```

returns:

```text
identity_reference
public_key
```

Generate KEM:

```text
GenerateEphemeralKEMRequest {}
```

returns:

```text
handle
public_key
```

Decapsulate:

```text
DecapsulateRequest {
    handle
    ciphertext
}
```

returns:

```text
shared_secret
```

Then immediately destroy the handle.

The helper must never provide an operation that exports a Secure Enclave private key.

---

# 33. Swift implementation

Conceptual implementation:

```swift
let identity =
    try SecureEnclave.MLDSA87.PrivateKey(...)

let kem =
    try SecureEnclave.MLKEM1024.PrivateKey.generate()

let publicKey = kem.publicKey

let secret =
    try kem.decapsulate(ciphertext)
```

Use the actual APIs exposed by the SDK targeted during implementation rather than duplicating assumptions from this document.

Availability must be runtime checked.

If the host lacks the required Secure Enclave APIs, return a clear capability error.

Do not silently downgrade to classical P-256.

---

# 34. Software provider

Create a generic Go abstraction:

```go
type IdentityProvider interface {
    PublicKey(ctx context.Context) ([]byte, error)
    Sign(ctx context.Context, contextLabel string, msg []byte) ([]byte, error)
}

type KEMProvider interface {
    Generate(ctx context.Context) (KEMHandle, []byte, error)
    Decapsulate(
        ctx context.Context,
        h KEMHandle,
        ciphertext []byte,
    ) ([]byte, error)
    Destroy(ctx context.Context, h KEMHandle) error
}
```

Implementations:

```text
internal/crypto/provider/se
internal/crypto/provider/software
```

Software implementation uses Go's `crypto/mldsa` and `crypto/mlkem` packages.

macOS implementation uses `qcat-se`.

This makes protocol tests platform-independent.

---

# 35. Go crypto dependencies

Use the Go standard library for:

```text
ML-KEM-1024
ML-DSA-87
SHA-512/256 for stable PeerIDs
SHA-384
HMAC-SHA-384
HKDF-Extract and HKDF-Expand
crypto/rand
```

Do not implement ML-KEM or ML-DSA directly.

---

# 36. Tailcat integration

Start by importing or forking the Tailcat package rather than reconstructing Tailscale networking from scratch.

Tailcat already has:

```text
Server
ConnInfo
DERP bootstrap
magicsock
netstack
WireGuard configuration
Meow/Meowed discovery
TCP forwarding
UDP support
exit-node support
```

Tailcat v0.6.0 currently includes TCP and UDP functionality and its PSK-enabled WireGuard transport.

Quantumcat should initially track the upstream Tailcat package.

Avoid a hard fork unless extension points prove insufficient.

---

# 37. Bootstrap protocol integration

Replace:

```text
Meow
    ↓
immediately authorize WG peer
```

with:

```text
QHello
    ↓
PQ authentication
    ↓
QServerHello
    ↓
QFinish
    ↓
authorize WG peer
```

The relevant Tailcat discovery code currently lives around `disco.go`, where `EncodeMeowPing`, `ParseMeowPing`, and `EncodeMeowed` implement the current bootstrap framing.

Quantumcat should implement its own packet prefix to avoid ambiguity.

For example:

```text
0x51 0x43 0x41 0x54
```

ASCII:

```text
QCAT
```

Followed by:

```text
version
message_type
length
payload
```

---

# 38. Message types

```text
0x01 ClientHello
0x02 ServerHello
0x03 ClientFinish
0x04 Error
```

Errors sent to unauthenticated clients should reveal very little.

Prefer silent drop for:

```text
unresolvable peer tag
bad signature
malformed packet
replay
rate limit
```

Detailed errors may be logged locally.

---

# 39. Maximum sizes

Set explicit constants.

Do not infer limits dynamically from attacker-controlled values.

For example:

```text
MaxHandshakePacket = 32 KiB
MaxIdentityKey     = implementation-specific constant
MaxKEMPublicKey    = implementation-specific constant
MaxKEMCiphertext   = implementation-specific constant
MaxSignature       = implementation-specific constant
```

Validate against Go/Apple's expected exact sizes where possible.

Reject trailing unexpected bytes.

---

# 40. Userspace transport

Quantumcat uses Tailcat’s userspace network stack for TCP and UDP services
and SOCKS5. Applications reach a published service through a local forward,
proxy, or SSH ProxyCommand. The standalone `mosh-qcat` helper in
`contrib/mosh-qcat` uses the public CLI for peer lookup and UDP forwarding.
It handles the SSH bootstrap and passes the session key only to `mosh-client`.

---

# 41. Routing

The CLI keeps peer IPv6 addresses in `fd7a:7163:6174::/48` inside the
userspace stack. Apple packet tunnel providers install a /128 route for
each ready server. The packet bridge maps the shared system address to
each session's WireGuard address and preserves TCP ports.

---

# 42. CLI

Target interface:

```bash
qcat identity init
qcat identity show

qcat peer add
qcat peer remove
qcat peer list
qcat peer show

qcat serve
qcat connect
qcat forward
qcat socks
qcat down
qcat status
qcat debug
```

Examples:

```bash
qcat identity init --name macbook
```

```bash
qcat peer add outpost outpost.qpeer
```

```bash
qcat forward outpost 2222:localhost:22
```

```bash
ssh localhost -p 2222
```

---

# 43. Server configuration

Example:

```toml
[identity]
name = "outpost"

[derp]
region = "auto"

[network]
address = "fdxx::1"

[[peers]]
name = "erik-macbook"
file = "/etc/qcat/peers/erik-macbook.qpeer"
address = "fdxx::2"
```

Client:

```toml
[identity]
name = "macbook"
provider = "secure-enclave"

[[peers]]
name = "outpost"
file = "~/.config/qcat/peers/outpost.qpeer"
address = "fdxx::1"
```

---

# 44. Private-key storage

## macOS

Persistent ML-DSA identity:

```text
Secure Enclave
```

Persist only the representation/reference needed to reopen it.

Prefer Keychain storage.

Ephemeral ML-KEM key:

```text
memory/Secure Enclave only
```

Do not persist it.

## Linux server

Store ML-DSA private identity key:

```text
/var/lib/qcat/identity.key
```

permissions:

```text
0600
```

owned by the dedicated `qcat` service account.

Later support may include:

* TPM
* PKCS#11
* Nitro Enclaves
* HSM
* Linux kernel keyring

None are required for v1.

---

# 45. Privilege separation

The network daemon should run with the minimum privileges required.

Where possible:

```text
qcat daemon
    │
    ├── networking process
    │
    └── key helper
```

The macOS Secure Enclave helper should perform only:

* key generation
* public-key retrieval
* signing
* decapsulation

It should not:

* open network sockets
* parse DERP
* configure routes
* process WireGuard packets

---

# 46. Secret erasure

Go cannot guarantee perfect compiler-resistant memory zeroization.

Still:

* limit lifetime of shared secrets
* overwrite byte buffers where possible
