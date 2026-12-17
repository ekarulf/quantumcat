# Quantumcat bootstrap v1 in Tamarin

The models check the [v1 protocol](../../PROTOCOL.md) at three different levels.
Each theory has its own state and proofs. The links between them are modeling
assumptions. There is no machine-checked composition or refinement to Go or Swift.

## Run the checks

Place [Tamarin](https://tamarin-prover.com/manual/master/book/002_installation.html)
and Maude on PATH. The tested versions are Tamarin 1.12.0 and Maude 3.5.1.
From the repository root, run

```sh
make verify-protocol
```

[verify.sh](verify.sh) requests all lemmas, treats warnings as errors and checks
each declaration against the prover summary. Full proofs and diagnostics go to
`.build/tamarin/*.log`. The open-chain setting controls precomputation. There is
no proof-depth or session bound. To inspect one theory independently, run

```sh
tamarin-prover +RTS -N1 -RTS --quit-on-warning --open-chains=25 --prove verification/tamarin/Handshake.spthy
```

An `all-traces` result establishes a property for every execution admitted by
that theory. An `exists-trace` result shows that at least one specified execution
is possible. Witnesses check that important paths are reachable. They give no
guarantee that an exchange will finish on a network that can drop traffic.
See the [Tamarin guide to trace properties](https://tamarin-prover.com/manual/master/book/007_property-specification.html).

## Handshake and key disclosure

[Handshake.spthy](Handshake.spthy) follows
[handshake.go](../../internal/protocol/handshake.go) and
[wire.go](../../internal/protocol/wire.go). The attacker controls traffic in both
directions, including the apparent DERP source, and can run concurrent sessions.
Public keys are observable. The client and server roles generate distinct
signing keys. Trusted pairing pins one descriptor per server identity. Pins
and authorizations persist in this theory. Cross-role key reuse and re-pairing
are outside its scope. A client identity can use multiple nodes, each of which
can run multiple handshakes. This model allows fresh responses even to repeated
hellos. That gives the network more freedom than the replay cache permits.

| Event | Meaning |
| --- | --- |
| `Started` | The client sends a context-signed, framed ClientHello with a fresh nonce and KEM key. |
| `Offered` | The server checks source, tag, intended server and signature, then signs the raw transcript and sends its proof. |
| `Finished` | The client checks the pinned descriptor, transcript signature and server proof, then sends the client proof. |
| `Installed` | The server verifies the finish for this source and completes installation before making the authenticated acknowledgement available. |
| `Accepted` | The client receives the expected acknowledgement. The PSK can now pass to the local transport. |

The correspondence lemmas match both identity keys, both WireGuard and
discovery key pairs, client nonce, transcript hash and PSK where available.
ClientHello signs the server PeerID. Agreement on the server transport keys
at `Started` and `Offered` relies on the fixed descriptor for that identity.
The server signs those keys in the ServerHello transcript.
For each side, authentication permits an exception for an earlier compromise
of the **peer's** signing key. A client acceptance establishes a prior server
installation. Delayed delivery means the lease might already have ended.

Either signing key can leak at any time. Direct PSK disclosure is available
after server installation or client acceptance for that transcript.
For each installed or accepted PSK, attacker knowledge requires either a peer
signing-key compromise before that event or disclosure of that very PSK for
that transcript before the attacker learned it. Other PSKs can be disclosed.
This covers later identity compromise and recovery following exposure of an
old PSK under the conditions in [DESIGN §22.6](../../DESIGN.md#226-pq-forward-secrecy-and-renewal-recovery).

The `renewal_after_old_psk_exposure` witness exercises two successful exchanges
on the same node. The attacker learns the first PSK before the second exchange
begins. Both identity keys are disclosed after the second acceptance. The two
secrecy lemmas supply the universal guarantees. Only the witness queries limit
the number of exchanges in the executions they request.

The [symbolic primitives](https://tamarin-prover.com/manual/master/book/004_cryptographic-messages.html)
model ML-DSA by signatures and ML-KEM by a fresh secret wrapped to a public
encapsulation key. The public decapsulation equation requires the matching
private key. Peer IDs, tags, transcript hashing, HKDF extract/expand and MACs
use ideal constructors. Anyone with a candidate public identity can compute the
tag. Frames are tagged tuples. The equality restriction enforces the modeled
signature and MAC checks. This abstraction assumes unique encodings, fresh
randomness, no collisions, secure primitives, and no exposure of ephemeral
KEM secrets or live confirmation keys.

## Replay cache

[Replay.spthy](Replay.spthy) projects `Server.Handle` and `Server.Expire` onto
one arbitrary resolved (PeerID, nonce) in one uninterrupted server instance.
A cache miss enters the model upon successful authenticated admission. A hit
must match the stored transport source and packet digest. Forgetting the
response leaves the nonce reserved until replay expiry. Revision labels let the
prover follow arbitrarily many retransmissions of one response.

The model orders pending expiry before replay expiry. The configured 30 and
300 seconds, wall-clock validity checks, restarts and capacity policies are
outside the proof. The post-expiry witness allows a fresh authenticated packet
with the same nonce. It makes no claim that an old timestamp would pass.

## Server lifecycle and revocation

[Lifecycle.spthy](Lifecycle.spthy) follows `Server.Handle`, the
[transport callback](../../internal/transport/transport.go),
[admission worker](../../third_party/tailcat/tailcat.go) and
[installation path](../../third_party/tailcat/quantumcat.go). A fresh handle
stands for one authenticated transcript and PSK. The scheduler can present a
valid finish for any proposal. Selection consumes the current generation for
that source, modeling deletion of competing pending transcripts. Old generation
labels may still produce inert proposals that cannot be selected. A subsequent
generation can start after the outstanding job succeeds or fails.

`CheckRenewal` requires the active slot's identity and discovery key.
`correct_renewal_owner` links each refresh to a matching prior installation.
Removal permits fresh admission. Expiry and removal are nondeterministic.
`no_competing_commit` and `no_competing_ack` cover competing proposals in
one generation. They leave open the separate question of stale cached replies
across successive committed generations. The model does not impose a global
ordering by client timestamp on unrelated hellos.

`Ack` records the decision to release an acknowledgement. On a duplicate
finish, `Server.Handle` checks authorization and returns a cached reply
without changing the lease. The transport sends it later. The lemma
`retry_check_before_revocation` orders the successful lookup relative to
withdrawal. It places no deadline on transmission or delivery.

**Revocation is sampled.** `HonestLookup` assumes that after an identity is
withdrawn from the effective authorization map, subsequent lookups cannot
succeed for it. Re-pairing, aliases and delays in loading a changed file are
outside this assumption. The model checks selection and retries against that
map. The `revocation_after_lookup` witness permits the following ordering.

```text
successful validity read → effective withdrawal → installation and decision to acknowledge
```

The [CLI reload](../../cmd/qcat/main.go) locks its map separately from the
transport's installation lock. A successful earlier validation alone cannot
guarantee authorization at publication, immediate disconnection, or a deadline
for cleanup. A stronger contract would require coordinating revocation and
installation at a shared commit point.

## Outside the claims

The theories stop at the WireGuard PSK boundary. They do not cover WireGuard
traffic-key retirement, a complete process-memory snapshot, continuing endpoint
control, timing channels, denial of service, helper isolation or byte parsing.
Use implementation tests alongside these models, and review the rules whenever
the wire format, pairing, retry, key schedule or installation logic changes.
