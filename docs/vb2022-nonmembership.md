# Revocation via Vitto--Biryukov non-membership

Reference: G. Vitto and A. Biryukov, *Dynamic Universal Accumulator with Batch
Update over Bilinear Groups*, CT-RSA 2022, pp. 395--426.
DOI: https://doi.org/10.1007/978-3-030-95312-6_17
Author preprint: https://orbilu.uni.lu/bitstream/10993/49497/1/accumulator.pdf

This change implements the Section 2 non-membership witness, the Section 6
hidden initialization, and the Section 7 proof in the existing BLS12-381 mandate.
It implements single additions and single-addition witness updates; it does not
implement the paper's batch-update/deletion/outsourcing machinery.

## Set and witness semantics

The manager's public set contains **revoked** credential identifiers. Issuance of
a valid credential does not add it to that set. Revocation calls `acc.add(e)`.
`create_non_membership_witness(e)` returns `None` for a revoked identifier.
Witness generation uses the manager's private state; this API is not a public
wallet-side computation from a digest alone.

In additive notation, with private alpha and f the product over initialization
and revoked elements, the manager returns

    d = f(-e),   C = ((f(alpha) - d) / (alpha + e)) P.

Verification requires d != 0 and

    pairing(C, e*P2 + Q2) + d*pairing(P, P2) = pairing(V, P2).

An existing witness updates after adding a different identifier a as

    C' = (a-e) C + V_old,   d' = (a-e) d.

Witness refresh is separate from online mandate generation. The boxplot
revocation-size experiment now precomputes the witness outside that timer;
the dedicated revocation-scale experiment still records refresh and mandate
generation as separate fields.

## Initialization and issuance bound

The apparently empty revoked set is initialized with a hidden polynomial as
required in Section 6. Its secret roots include elements of each maximal
prime-power order dividing BLS12-381 Fr's multiplicative group order. Remaining
roots are sampled privately, bringing the total to `witness_capacity + 1`.
The initial digest therefore is not simply the public generator.

`Accumulator::new()` selects capacity 1024. For another bound, use
`Accumulator::with_witness_capacity(n)` with n >= 11. The manager refuses to
issue witnesses for more than n distinct identifiers over that accumulator's
lifetime; refresh for an already registered identifier is allowed. This is an
explicit prototype capacity, not a claim of unlimited witness issuance. Choose
the deployment capacity before setup and retain the private manager state.

Never publish a serialized `Accumulator`: it contains the trapdoor,
initialization elements and issuance accounting. Only `pk` and `current_val`
belong in the public registry. Backup/restore must preserve the complete private
manager state and its issuance bound.

## Hidden proof and credential binding

`NonMembershipProof` implements Section 7, including Pedersen commitments to d
and its inverse. The inverse relation proves d is nonzero without publishing d.
Its bases are independently derived using arkworks' hash-to-curve, rather than
known scalar multiples of the generator.

The proof is composed into the mandate under one Fiat--Shamir challenge. Its
identifier response is the credential proof's `z_e`; it has no independent
identifier that could be replaced with another user's non-revoked value. The
transcript includes both the current accumulator digest and manager public key.

The previous code omitted the second BBS+ randomized-presentation relation.
That relation is now checked as well, to bind the accumulator identifier to the
credential's actual signed secret and attributes. The response to inverse r1
and the hidden signature blinding response enforce the relation. Identity-point
credential presentations are rejected.

## Compatibility, measurements and scope

The accumulator patch was initially profile `0.2`; the current profile is
`0.3-no-range`. See [Equation 8 implementation](equation8-implementation.md) for
the completed CRLN algebra, issuance binding, Agent signatures and gateway path.
The range proof remains explicitly deferred. The new identity/signature bases
also require recreating local demo credentials, not just witnesses.

Old proof sizes and timings do not measure the current protocol. Re-run the
relevant benchmarks; do not infer revised performance by editing old CSVs or
paper tables. The manuscript's numbers have not been updated by this code change.

## Validation

Run `cargo test --workspace --all-targets`.

The accumulator unit tests check initialization, witness capacity, nonzero d,
wrong identifiers, duplicate additions and public witness updates. Integration
tests check honest mandates and serialization, revocation and stale proofs,
refresh after unrelated revocation, borrowed witnesses, altered credential
identifiers/bases, tampered inverse commitments, shared-identifier responses,
wrong accumulator keys, and fresh presentation randomness.
