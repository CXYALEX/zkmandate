use ark_bls12_381::{Fr as Scalar, G1Projective as G1};
use ark_ec::Group;
use ark_ff::UniformRand;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::{One, Zero};
use std::ops::Mul;
use zkmandate_core::protocol::bench_context;
use zkmandate_core::{
    Accumulator, Issuer, MandateProof, NonMembershipWitness, Prover, ThresholdCommittee, User,
    Verifier,
};

struct Setup {
    issuer: Issuer,
    user: User,
    acc: Accumulator,
    committee: ThresholdCommittee,
}

impl Setup {
    fn new() -> Self {
        let issuer = Issuer::new(2);
        let mut user = User::new(
            Scalar::rand(&mut rand::thread_rng()),
            vec![Scalar::from(4u64), Scalar::from(7u64)],
        );
        let request = user.prepare_issuance_request(&issuer.pk);
        let response = issuer
            .issue_blind_credential(request, &user.attributes, user.pk)
            .unwrap();
        assert!(user.finalize_credential(response, &issuer.pk));
        Self {
            issuer,
            user,
            acc: Accumulator::with_witness_capacity(16),
            committee: ThresholdCommittee::new(3, 2),
        }
    }

    fn witness(&mut self) -> NonMembershipWitness {
        self.acc
            .create_non_membership_witness(self.user.cred.as_ref().unwrap().e)
            .unwrap()
    }

    fn prove(&self, user: &User, witness: NonMembershipWitness) -> MandateProof {
        Prover::create_mandate(
            user,
            &bench_context(b"nonmembership-test", Scalar::from(19u64)),
            1,
            self.committee.pk,
            &self.issuer.pk,
            Some(witness),
            self.acc.pk,
            self.acc.current_val,
        )
        .0
    }

    fn verify(&self, proof: &MandateProof) -> bool {
        Verifier::verify(
            proof,
            &bench_context(b"nonmembership-test", Scalar::from(19u64)),
            self.committee.pk,
            self.issuer.pk.h_vec.clone(),
            self.issuer.pk.h0,
            None,
            self.acc.pk,
            self.acc.current_val,
            self.issuer.pk.w,
        )
    }
}

#[test]
fn valid_mandate_and_canonical_round_trip() {
    let mut setup = Setup::new();
    let witness = setup.witness();
    let proof = setup.prove(&setup.user, witness);
    assert!(setup.verify(&proof));
    let mut bytes = Vec::new();
    proof.serialize_compressed(&mut bytes).unwrap();
    let restored = MandateProof::deserialize_compressed(bytes.as_slice()).unwrap();
    assert!(setup.verify(&restored));
}

#[test]
fn revoked_identifier_cannot_get_a_new_witness_or_use_an_old_one() {
    let mut setup = Setup::new();
    let id = setup.user.cred.as_ref().unwrap().e;
    let witness = setup.witness();
    let old_proof = setup.prove(&setup.user, witness);
    assert!(setup.verify(&old_proof));
    assert!(setup.acc.add(id));
    assert!(setup.acc.create_non_membership_witness(id).is_none());
    assert!(!setup.verify(&old_proof));
    assert!(Prover::try_create_mandate(
        &setup.user,
        &bench_context(b"nonmembership-test", Scalar::from(19u64)),
        1,
        setup.committee.pk,
        &setup.issuer.pk,
        Some(witness),
        setup.acc.pk,
        setup.acc.current_val
    )
    .is_err());
}

#[test]
fn unrelated_revocation_requires_refresh_and_then_succeeds() {
    let mut setup = Setup::new();
    let mut witness = setup.witness();
    let id = setup.user.cred.as_ref().unwrap().e;
    let revoked = id + Scalar::one();
    let old_digest = setup.acc.current_val;
    let old_proof = setup.prove(&setup.user, witness);
    assert!(setup.acc.add(revoked));
    assert!(!setup.verify(&old_proof));
    assert!(witness.update_on_addition(id, revoked, old_digest));
    assert!(setup.verify(&setup.prove(&setup.user, witness)));
}

#[test]
fn another_identifiers_witness_cannot_authorize_a_revoked_credential() {
    let mut setup = Setup::new();
    let id = setup.user.cred.as_ref().unwrap().e;
    let other_id = id + Scalar::one();
    assert!(setup.acc.add(id));
    let witness = setup.acc.create_non_membership_witness(other_id).unwrap();
    assert!(Prover::try_create_mandate(
        &setup.user,
        &bench_context(b"nonmembership-test", Scalar::from(19u64)),
        1,
        setup.committee.pk,
        &setup.issuer.pk,
        Some(witness),
        setup.acc.pk,
        setup.acc.current_val
    )
    .is_err());
}

#[test]
fn changing_bbs_identifier_and_base_cannot_reuse_an_unrevoked_witness() {
    let mut setup = Setup::new();
    let original_id = setup.user.cred.as_ref().unwrap().e;
    let fake_id = original_id + Scalar::one();
    assert!(setup.acc.add(original_id));
    let witness = setup.acc.create_non_membership_witness(fake_id).unwrap();
    let mut attacker = setup.user.clone();
    let credential = attacker.cred.as_mut().unwrap();
    // Public algebra preserves the pairing for (A,e',B'), but B' is no
    // longer a commitment to the signed attributes. The second BBS relation
    // must reject it even though the non-membership witness for e' is valid.
    credential.b += credential.a.mul(fake_id - original_id);
    credential.e = fake_id;
    assert!(!setup.verify(&setup.prove(&attacker, witness)));
}

#[test]
fn nonmembership_components_and_shared_identifier_response_are_bound() {
    let mut setup = Setup::new();
    let witness = setup.witness();
    let proof = setup.prove(&setup.user, witness);
    assert!(setup.verify(&proof));
    let mut bad = proof.clone();
    bad.z_e += Scalar::one();
    assert!(!setup.verify(&bad));
    let mut bad = proof.clone();
    bad.non_membership.e_d += G1::generator();
    assert!(!setup.verify(&bad));
    let mut bad = proof.clone();
    bad.non_membership.e_d_inv += G1::generator();
    assert!(!setup.verify(&bad));
    let mut bad = proof.clone();
    bad.non_membership.s_w += Scalar::one();
    assert!(!setup.verify(&bad));
    let mut bad = proof.clone();
    bad.a_prime = G1::zero();
    bad.bar_a = G1::zero();
    assert!(!setup.verify(&bad));
    setup.acc = Accumulator::with_witness_capacity(16);
    assert!(!setup.verify(&proof));
}

#[test]
fn independent_presentations_randomize_witness_commitments() {
    let mut setup = Setup::new();
    let witness = setup.witness();
    let first = setup.prove(&setup.user, witness);
    let second = setup.prove(&setup.user, witness);
    assert!(setup.verify(&first));
    assert!(setup.verify(&second));
    assert_ne!(first.non_membership.e_c, second.non_membership.e_c);
    assert_ne!(first.non_membership.e_d, second.non_membership.e_d);
    assert_ne!(first.non_membership.e_d_inv, second.non_membership.e_d_inv);
}
