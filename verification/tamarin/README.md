# QuantumCat pairing, bootstrap v1 and qrelay in Tamarin

Two models check [interactive pairing](#interactive-pairing),
three check the [v1 protocol](../../PROTOCOL.md), two check
[renewal over SOCKS5](#renewal-over-socks5) and two check
[qrelay](../../cmd/qrelay/README.md) forwarding and its optional mesh.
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

## Interactive pairing

[Pairing.spthy](Pairing.spthy) follows the
[endpoint protocol](../../internal/discovery/pair.go) and the
[terminal decision](../../cmd/qcat/pair.go). An operator opens a fresh
invitation for a registered server. A trusted scan or paste supplies the
intended server ID and invitation secret. Multiple clients can receive
the same invitation. The network controls delivery, including replay
and concurrency. It sees the signed public descriptor, channel and opening
proof. Either signing key and the invitation can leak independently.

Compare all six digits on the client and the server. If they match, the
client user chooses **Codes match** and the server operator approves the
request. Either person can go first. If the codes differ or one screen
is unavailable, cancel. This applies to scanned and pasted private
invitations, including `qcat join`.

| Event | What it represents |
| --- | --- |
| `Requested` | The client verified the published transport keys and signed a request with a fresh nonce. |
| `Displayed` | The server checked the client signature, channel, server ID and both transport keys before showing the prompt. |
| `Confirmed` | The client user explicitly confirmed the code comparison for this request. The client signed the full request digest and sent the encrypted confirmation. |
| `Approved` | The operator explicitly approved the displayed request under a locally chosen name. |
| `CheckedConfirmation` | The server decrypted the confirmation under the invitation key and verified the signature with the requesting client's key. |
| `Granted` | The server committed the authorization after both operator approval and confirmation verification. |
| `Accepted` | The client verified the signed affirmative decision against its request digest and the digest of its exact encrypted confirmation. |
| `Pinned` | The client saved the server locally. |

The opening proof uses v1. The request, confirmation and decision each
use a distinct v2 signature context. The confirmation frame includes a
fresh public IV. The server signs the hash of that complete frame in its
approval. A denial can be issued immediately and carries no confirmation
hash. `SavePin` can follow `VerifyDecision` immediately. The proofs assume
the user obtained the invitation from the intended server and require no
additional manual server ID check. Public links, public QR codes and
`.qpeer` imports follow separate verification flows outside this model.

The lemmas check the origin of signed transport keys and requests,
invitation secrecy until disclosure, one grant per invitation and one
pin per request. The stored alias must be the one the operator chose
for this client. The client-supplied label remains in the signed request.

* A grant always needs an explicit operator choice and a verified client
  confirmation for the same request. Anyone with a copied invitation may
  submit a request under their own key. A grant for a modeled device
  without its user's confirmation requires disclosure of both the
  device's signing key and the invitation secret.
* A pin always needs the client's explicit choice. Unless the server
  signing key was compromised, a pin also requires the server to have
  checked the exact confirmation frame sent by this client and then
  granted access.
* An aborted window cannot grant access. Cancelling the client comparison
  prevents a pin for that request. A later failure to save the pin leaves
  an already committed server grant in place.

Witnesses cover both orders of the two choices, cancellation after the
operator approves, refusal before or after the client confirms, and a
server grant that survives cancellation of the client's final save.

The screen events compare the complete digest used to compute the
displayed code. The model makes no inference from equality of six
digits. It does not quantify guessing, code collisions, human mistakes
or substitution of a QR code or pasted link. Each user can choose
independently. The model uses ideal signatures, hashing and tagged encryption,
one origin and a fixed transport descriptor per server. It abstracts
registration validation, the clock and the final store write. Revocation
after a grant is a separate lifecycle concern.

[PairingWindow.spthy](PairingWindow.spthy) models the
[Worker](../../deploy/discovery/src/pair.js) during one registration
interval. It treats a valid owner proof and fresh opening timestamp as a
single-use permit. The channel is public and the frames are opaque.
Linear socket states allow a single client to send one request and at
most one subsequent confirmation. The server can send a single reply
after the request, including an early denial. The endpoints enforce the
confirmation requirement for positive decisions. Disconnect, expiry and
withdrawal close the window. The deadline is a state transition,
independent of alarm delivery. Witnesses cover both reply paths,
disconnection after a request, expiry after a confirmation and opening
a new window after expiry. The model assumes serialized state
changes and omits timestamp arithmetic, frame sizes and network delivery.
The endpoint proofs do not depend on the Worker enforcing these limits.

## Relay selection and pinned keys

In the pairing and handshake models, a server's fixed descriptor consists
of its signing identity, WireGuard public key and discovery public key.
The client also saves the signed map provider and region when pairing
through discovery. Those routing details are outside the models.

On connect, the client can [refresh the relay list](../../internal/discovery/relays.go)
for that region or use saved nodes. The [connection code](../../internal/transport/connect.go)
changes only the route for this connection. The proofs assume that the
pinned keys and authorizations stay unchanged across either path. The
handshake already permits an adversary to control network delivery.
Tamarin does not verify the map parser, cache freshness, relay availability
or the Go code that preserves the pins.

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

## Original DERP lifecycle and revocation

[Lifecycle.spthy](Lifecycle.spthy) retains the original DERP-only model
as a baseline. It abstracts the earlier behavior of `Server.Handle`, the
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

This ordering describes the earlier implementation. The [CLI reload](../../cmd/qcat/main.go)
now publishes changes through `UpdateAuthorization`, which shares the
installation lock. The renewal theories below model that stronger contract.

## Renewal over SOCKS5

These two theories describe the [renewal transport](../../PROTOCOL.md#renewal-over-socks5).
Both use `Register` to model atomic state access. Each load sees the last
store at that address. The rules specify when to check and update state.
These assumptions require the same ordering across callbacks, including
revocation and lease expiry. See the [shared worker](../../third_party/tailcat/bootstrap.go)
and [client exchange](../../internal/transport/transport.go).

### Server

[Renewal.spthy](Renewal.spthy) abstracts an entire DERP admission as one
step. It checks renewals begun against live nodes. Pending initial admissions
and their cached replies are outside its scope. Each admission gets a fresh
instance, including reuse of the same WireGuard key. A successful SOCKS5
dispatch captures the live instance. The scheduler can present valid finishes
on either path, even with a different apparent source or after readmission.

Both paths use one set of pending transcripts and one current receipt per
instance. Each window allows competing hellos and at most one selection.
`selection_matches_instance` checks the owner and discovery key before
selection invalidates competing offers and the preceding receipt. This
invalidation stands even if installation fails. The model checks that each
commit matches the installed binding, that retries refer to a prior commit,
and that neither a competing finish nor a superseded receipt can obtain a
new acknowledgement.
`no_revival` rules out releasing a reply for an old offer after removal.
The readmission witness exercises delivery of that old proof to the new node.

The server samples authorization and
liveness at the decision to commit or release a cached reply. `HonestLookup`
uses the same monotone withdrawal assumption as Lifecycle. The model allows
withdrawal between selection and installation. A decision already made
cannot be recalled. Network delivery can occur later.

### Client

[RenewalClient.spthy](RenewalClient.spthy) models one deadline per attempt,
set before dialing. The SOCKS path requires a successful
`CONNECT rekey.qcat.invalid:1`. Each retry uses the original signed hello
or the finish for the single chosen offer. A path change preserves the
deadline and frame. Once the attempt ends, a late connection callback
cannot authorize another dial or send. Responses use the path of the
corresponding request and can arrive out of order. The witnesses cover a
late connection after cancellation, a late reply after expiry, tunnel-only
renewal, a repeated hello over DERP and two ways to recover a lost
acknowledgement. The client can retry the finish over DERP or as the first
frame on a replacement SOCKS stream.

These are authenticated-event models. They rely on the v1 signature and
proof checks, the shared nonce reservation, correct mapping of a tunnel
address to a peer, and client trust checks on each send. Expiry and
cancellation are events. The models omit elapsed time, socket shutdown,
SOCKS parsing, secret erasure and the Apple interface and port allocator.
A tunnel frame may itself traverse a relay. A successful witness gives no
guarantee of a direct route or eventual recovery.

## Relay forwarding and registry updates

[Relay.spthy](Relay.spthy) follows the [frame filter](../../cmd/qrelay/filter.go),
[local policy](../../cmd/qrelay/policy.go) and [registry](../../cmd/qrelay/registry.go).
It projects an instance onto one permanent pin, one distinct potential registry
member and arbitrary ordinary clients. Each accepted connection has a fixed
DERP source. The environment can repeat frames on any open connection.
The event `Decision` for a frame describes the instant the policy is sampled.
A later withdrawal cannot recall a packet already admitted to a queue.

The model separates a snapshot update from an interval of membership. Each
new interval gets a fresh label. A full update retaining a member can leave
that interval unchanged. A successful conditional check (HTTP 304) can
confirm only a live interval. Withdrawal and deadline expiry each consume it.
A later grant needs a new label. The model permits overlapping staged updates
and assumes validation, including revision and ETag checks, succeeds before
`Validated`. A restored grant relies on a fresh, validated and previously
saved snapshot. File operations, restart behavior and the 24-hour clock are
abstracted. Expiry is an independent event that can occur during a refresh.

The safety lemmas check source binding, approval of an endpoint, isolation of
ordinary clients, persistence before use, and rejection of stale grants and
late confirmations. Witnesses show a failed save during service, a withdrawal
on an open channel, expiry during an outage and forwarding to a permanent pin
after expiry. Only the witness queries constrain the examples to short traces.

## Mesh forwarding

[Mesh.spthy](Mesh.spthy) projects [a single mesh hop](../../cmd/qrelay/mesh.go)
onto an originating and a receiving relay. A key can be approved by both,
either or neither at the respective sampling times. Those observations are
independent inputs to this model. Run the same argument with the two roles
exchanged for the opposite direction. A fresh frame label tracks one transfer
and imposes no uniqueness requirement on repeated payloads.

The model assumes DERP source authentication, a protected TLS watch stream
and honest handling by members until the mesh key is disclosed. It checks that
the sender admits only packets from a bound local source with an approved
endpoint. The receiver checks the original endpoints against its own policy.
Receipt requires a matching authenticated send unless the key has leaked.
Each modeled frame can be accepted at most once. A forwarded frame terminates
at its receiving relay. Route discovery and the one-hop topology are assumptions.

The witnesses include a successful transfer, a policy mismatch followed by
successful use of the same watch, and a forged source claim after key exposure.
The last case illustrates why every holder of the shared secret must be trusted.
Even in that case, two unapproved endpoints cannot pass the receiving policy.

## Outside the claims

The bootstrap theories stop at the WireGuard PSK boundary. The models omit WireGuard
traffic-key retirement, a complete process-memory snapshot, continuing endpoint
control, timing channels, denial of service, helper isolation or byte parsing.
Use implementation tests alongside these models, and review the rules whenever
the wire format, pairing, retry, key schedule or installation logic changes.
