# Equation 8 implementation: profile 0.3-no-range

This implementation covers the credential, revocation, CRLN algebra, and audit
relations in Equation 8, with the **1 <= k <= L range/set-membership proof
deferred in this profile**. Thus it verifies slot consistency
and detects slot reuse; it does not prove that a malicious holder used a slot
inside the quota. A client can otherwise choose a fresh index outside 1..L.
Do not report the current profile as cryptographically enforcing a finite quota.

## Relation mapping

All group expressions below use additive notation. The signature constant is
P = G1::generator(); the independently hashed identity base is g.

| Paper relation | Implementation |
| --- | --- |
| 1: randomized BBS relation | Shared responses z_e and z_r2; pairing(A',w)=pairing(barA,G2), A' nonidentity |
| 2: signed secret and attributes | B''/r1 - h0*s_hidden - h1*sk - sum(hidden hi*mi) = P + sum(disclosed hi*mi) |
| 3: non-revocation | Vitto–Biryukov Section 7 proof sharing the credential response z_e |
| 4: nullifier | nu = Q_scope*v, with v*(sk+k)=1; range part deferred |
| 5: hidden trace factor | tilde_nu = J_scope*v is kept implicit and never serialized |
| 6: tag | F = g*sk + c*J_scope*v, sharing sk and v |
| 7: ciphertext C1 | C1 = g*rho |
| 8: ciphertext C2 | C2 = g*sk + Y*rho, sharing the signed sk and rho |

Q_scope and J_scope use separate domain-separated arkworks hash-to-curve
instances (MapToCurveBasedHasher, DefaultFieldHasher<Sha256,128>, WBMap on
BLS12-381 G1). Hashing a scalar and multiplying a known generator is no longer
used for these bases. Issuer message generators and the independent Pedersen
blinding base likewise use hash-to-curve.

The deterministic public attribute commitment has been removed. Hidden
attributes occur only in the randomized BBS relation and its responses.
Disclosed attributes are a strictly ordered list of zero-based indices into
User::attributes; index 0 here is the paper's first ordinary attribute, not sk.
The secret-key message is never eligible for disclosure.

## Keeping the trace factor hidden

Let t=sk+k and v=1/t. With a fresh random r, publish only the Pedersen commitment

    A = P*t + H*r.

Prove knowledge of the same sk,k,v,r and w satisfying

    A = P*(sk+k) + H*r,
    P = A*v + H*w,
    nu = Q_scope*v,
    F = g*sk + c*J_scope*v.

An honest prover takes w=-v*r. All four are representation relations combined
with the BBS, ciphertext, and non-membership relations under one Fiat–Shamir
challenge. In particular z_sk is shared with the BBS and ciphertext equations;
z_k is shared with A; z_inverse is shared by the inverse, nullifier, and tag.

Extraction gives (v*t-1)P + (v*r+w)H = 0. Unless v*t=1, these known extracted
scalars compute the discrete-log relationship between the independent bases
P and H. Under the discrete-log assumption this enforces v*(sk+k)=1, and hence
the paper's two inverse-exponent relations, without revealing J_scope*v.
The fresh A is hiding; it is not the old deterministic attribute commitment.
This is a concrete Sigma-protocol realization of the paper's relation, with an
auxiliary hiding commitment and responses; it is not a claim that the old
incomplete proof serialization already implemented that relation.

The transcript domain is ZKMANDATE_EQ8_V3_NO_RANGE. It includes the full issuer
public key, regulator key, context, all proof points, reconstructed commitments,
accumulator key and current digest. The context includes the canonical Intent
hash, scope, agent public key and disclosed attributes. The public tag challenge
c is recomputed from Intent hash, scope and agent key; it is separate from the
Fiat–Shamir challenge.

## Issuance and revocation

prepare_issuance proves knowledge of the same sk in the blind BBS commitment and
the issuer-verified public identity. Attributes are public inputs checked against
issuer-side verified values. issue_credential is an administrative operation:
verified_attributes and verified_user_pk must be enrollment results, not values
accepted from an unauthenticated applicant. The core issuer and private CLI
state record the (pk_U,e) mapping used for revocation.

The public registry includes no issuer secret, accumulator trapdoor, or committee
secret shares. Local setup writes a separate mode-0600 issuer/accumulator file
and one mode-0600 file per committee member. Holders retain their own issued
credential and non-membership witness. revoke_user updates the revoked set;
refresh_witness applies published additions and checks the final current digest.
The manager's lifetime witness-issuance capacity defaults to 1024, as described
in vb2022-nonmembership.md. The CLI administrator is a single-writer local
fixture, rather than an authenticated enrollment server.

## Agent and Wallet separation

The commands agent_keygen, create_mandate, and sign_request implement the roles
separately. create_mandate needs the ephemeral public key, never its seed.
sign_request needs the agent seed, never the user's credential secret. The SDK
uses these separate commands. full_mandate composes them as a local convenience
for test and benchmark callers; it does not create a fresh issuer or credential.

Actual Ed25519 signs the canonical action, Intent, proof, scope and all envelope
fields. Strict verification rejects replaced agent keys, modified payloads and
invalid signatures. Stolen mandates cannot be rebound to another channel simply
by changing an outer public-key field.

## Gateway and Intent schema

The proxy requires a trusted registry and server policy. At startup it pins
long-term keys. Each tool request reloads the current revocation digest and
server-selected scope. It verifies the signature, disclosed-attribute policy,
Intent/Action match, envelope consistency and composite proof before atomically
consuming the proof's nullifier in SQLite. Only the successful inserter executes
the Action. Same-challenge duplicates reject without identity recovery;
different-challenge duplicates reject and recover identity from the first
validated record and current validated proof. Store errors fail closed.

A policy has scope, tools, and optional required_attributes (index and base64
canonical scalar). Scope is server configuration, normally service/tool/epoch,
not a caller-selected fresh value. Required attributes are exact public scalar
matches. An empty attribute policy intentionally requires only a valid credential.
A richer policy language needs explicit predicate/schema support.

Intent has a required tool and optional:

- arguments: exact equality with the entire Action argument object;
- constraints: per-argument equals, integer maximum, and path_prefix predicates.

Unknown intent fields and constraint operators reject. A tool-only intent
intentionally authorizes any arguments to that tool. Canonical JSON recursively
sorts object keys, preserves array order, and accepts integers, strings, booleans,
null and objects/arrays. Floating-point numbers are rejected; this is the
protocol's restricted canonical encoding, not a claim of full RFC 8785 support.
path_prefix checks path components and rejects dot segments; backend confinement
and symlink resolution still belong to the backend's trusted namespace.
Only the signed name and arguments are forwarded to the tool backend.

The SDK treats REQUIRE_USER_CONFIRMATION as pending unless its explicit callback
returns True, and requires a real issued credential. Its local wallet file is
mode-0600 and replaced atomically. This is a software wallet, not an enclave;
its slot counter assumes a single process and is not hardware rollback protection.

## Threshold opening

Each member can produce a Chaum–Pedersen equality-of-discrete-logs proof for its
partial decryption. Aggregation verifies the proof, distinct participant indices,
threshold, and that interpolated public shares match the committee key. The CLI
decrypt_share and recover_identity commands use separate member secret files.
Local setup uses Shamir sharing; a networked DKG ceremony, VDR network client,
hardware wallet and human audit-approval service are deployment components, not
implemented by these local commands.

## Compatibility and validation

Version 0.3-no-range changes bases, issuance proofs, mandate fields, and request
signatures. Recreate local demo credentials, registry and precomputed requests.
The proxy refuses legacy nullifier databases; initialize the new format with a
new quota epoch rather than dropping spent state in a live epoch.

    cargo test --workspace --release --locked
    cargo build --workspace --release --locked
    python3 -m unittest discover -s tests -p 'test_authorization.py' -v
    PYTHONPATH=python python3 -m unittest discover -s python/zkmandate_sdk/tests -p 'test_client.py' -v

Set CARGO_TARGET_DIR for Python tests if binaries are built outside target/.
Core negative tests include malicious choices made before Fiat–Shamir hashing,
not only post-serialization tampering. Test-only malicious-prover hooks are
private and absent from the release proof API.

A proof with n hidden ordinary attributes serializes to 1208 + 32*n bytes under
arkworks compressed BLS12-381 encoding: 1848 bytes for n=20. This excludes JSON,
base64 expansion, disclosed-attribute/context fields and the Ed25519 envelope.
It also excludes the deferred range proof.

Primary implementation references:

- https://docs.rs/ed25519-dalek/2.2.0/ed25519_dalek/struct.VerifyingKey.html#method.verify_strict
- https://docs.rs/ark-ec/0.4.2/ark_ec/hashing/index.html
- https://orbilu.uni.lu/bitstream/10993/49497/1/accumulator.pdf (Sections 2, 6, 7)
