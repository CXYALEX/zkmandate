//! Vitto--Biryukov, CT-RSA 2022, Sections 2, 6 and 7.
//! The manager accumulates revoked credential identifiers. Its trapdoor and
//! initialization elements stay private; holders receive (C, d) witnesses.

use ark_bls12_381::{g1::Config, Bls12_381, Fr as Scalar, G1Projective as G1, G2Projective as G2};
use ark_ec::{
    hashing::{curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve},
    pairing::{Pairing, PairingOutput},
    AffineRepr, Group,
};
use ark_ff::{field_hashers::DefaultFieldHasher, Field, UniformRand};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::{One, Zero};
use sha2::{Digest, Sha256};
use std::{ops::Mul, sync::OnceLock};

type GT = PairingOutput<Bls12_381>;

/// Secret manager state. Do not publish its serialization; publish only pk and current_val.
#[derive(Clone, CanonicalSerialize, CanonicalDeserialize)]
pub struct Accumulator {
    pub pk: G2,
    pub current_val: G1,
    secret_s: Scalar,
    initial_elements: Vec<Scalar>,
    elements: Vec<Scalar>,
    polynomial_at_s: Scalar,
    witness_capacity: usize,
    issued_identifiers: Vec<Scalar>,
}

#[derive(Clone, Copy, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct NonMembershipWitness {
    pub c: G1,
    pub d: Scalar,
}

impl Default for Accumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl Accumulator {
    /// Prototype default: at most 1024 distinct identifiers may receive witnesses.
    /// Refreshes for the same identifier do not consume another slot.
    pub fn new() -> Self {
        Self::with_witness_capacity(1024)
    }

    pub fn with_witness_capacity(witness_capacity: usize) -> Self {
        assert!(witness_capacity >= INITIAL_ROOT_EXPONENTS.len() - 1);
        let mut rng = rand::thread_rng();
        let secret_s = nonzero_scalar(&mut rng);
        let mut initial_elements = Vec::with_capacity(witness_capacity + 1);

        // Section 6: include roots of each maximal prime-power order in Fr*,
        // then fill to NMWitnessesMax + 1 secret roots. Roots of f are -elements.
        for &(exponent, proper_divisor) in INITIAL_ROOT_EXPONENTS {
            loop {
                let root = nonzero_scalar(&mut rng).pow(exponent);
                if root.pow([proper_divisor]) != Scalar::one() && root != secret_s {
                    initial_elements.push(-root);
                    break;
                }
            }
        }
        while initial_elements.len() <= witness_capacity {
            let value = nonzero_scalar(&mut rng);
            if value != -secret_s && !initial_elements.contains(&value) {
                initial_elements.push(value);
            }
        }
        let polynomial_at_s = initial_elements
            .iter()
            .fold(Scalar::one(), |v, x| v * (secret_s + x));
        Self {
            pk: G2::generator().mul(secret_s),
            current_val: G1::generator().mul(polynomial_at_s),
            secret_s,
            initial_elements,
            elements: Vec::new(),
            polynomial_at_s,
            witness_capacity,
            issued_identifiers: Vec::new(),
        }
    }

    /// Revoke one identifier. Duplicate additions leave the set and digest unchanged.
    pub fn add(&mut self, identifier: Scalar) -> bool {
        if identifier.is_zero()
            || identifier == -self.secret_s
            || self.initial_elements.contains(&identifier)
            || self.elements.contains(&identifier)
        {
            return false;
        }
        self.elements.push(identifier);
        self.polynomial_at_s *= self.secret_s + identifier;
        self.current_val = self.current_val.mul(self.secret_s + identifier);
        true
    }

    /// Manager-side issuance of (C,d), Section 2. The hidden initialization
    /// polynomial is included in both f(alpha) and f(-identifier).
    pub fn create_non_membership_witness(
        &mut self,
        identifier: Scalar,
    ) -> Option<NonMembershipWitness> {
        if identifier.is_zero()
            || identifier == -self.secret_s
            || self.initial_elements.contains(&identifier)
            || self.elements.contains(&identifier)
        {
            return None;
        }
        let known = self.issued_identifiers.contains(&identifier);
        if !known && self.issued_identifiers.len() >= self.witness_capacity {
            return None;
        }
        let d = self
            .initial_elements
            .iter()
            .chain(&self.elements)
            .fold(Scalar::one(), |v, x| v * (*x - identifier));
        if d.is_zero() {
            return None;
        }
        let exponent = (self.polynomial_at_s - d) * (self.secret_s + identifier).inverse()?;
        if !known {
            self.issued_identifiers.push(identifier);
        }
        Some(NonMembershipWitness {
            c: G1::generator().mul(exponent),
            d,
        })
    }

    pub fn verify_non_membership(
        acc_val: G1,
        pk: G2,
        witness: &NonMembershipWitness,
        identifier: Scalar,
    ) -> bool {
        let g2 = G2::generator();
        let key = pk + g2.mul(identifier);
        if identifier.is_zero()
            || witness.d.is_zero()
            || acc_val.is_zero()
            || pk.is_zero()
            || key.is_zero()
        {
            return false;
        }
        Bls12_381::pairing(witness.c, key) + Bls12_381::pairing(G1::generator().mul(witness.d), g2)
            == Bls12_381::pairing(acc_val, g2)
    }
}

impl NonMembershipWitness {
    /// Public, single-addition update from Section 2. The digest is the old value.
    pub fn update_on_addition(
        &mut self,
        identifier: Scalar,
        added: Scalar,
        old_digest: G1,
    ) -> bool {
        let difference = added - identifier;
        if self.d.is_zero() || difference.is_zero() {
            return false;
        }
        self.c = self.c.mul(difference) + old_digest;
        self.d *= difference;
        true
    }
}

/// Section 7 proof. The response for y is shared with the credential's z_e,
/// rather than serialized again, to enforce equality of the hidden identifier.
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct NonMembershipProof {
    pub e_c: G1,
    pub e_d: G1,
    pub e_d_inv: G1,
    pub t_sigma: G1,
    pub t_rho: G1,
    pub s_u: Scalar,
    pub s_v: Scalar,
    pub s_w: Scalar,
    pub s_sigma: Scalar,
    pub s_rho: Scalar,
    pub s_delta_sigma: Scalar,
    pub s_delta_rho: Scalar,
}

pub(crate) struct NonMembershipProtocol {
    proof: NonMembershipProof,
    sigma: Scalar,
    rho: Scalar,
    tau: Scalar,
    pi: Scalar,
    delta_sigma: Scalar,
    delta_rho: Scalar,
    d: Scalar,
    r_u: Scalar,
    r_v: Scalar,
    r_w: Scalar,
    r_sigma: Scalar,
    r_rho: Scalar,
    r_delta_sigma: Scalar,
    r_delta_rho: Scalar,
    commitments: Commitments,
}

struct Commitments {
    r_a: G1,
    r_b: G1,
    r_e: GT,
    r_sigma: G1,
    r_rho: G1,
    r_delta_sigma: G1,
    r_delta_rho: G1,
}

impl NonMembershipProtocol {
    pub(crate) fn new(
        witness: NonMembershipWitness,
        identifier: Scalar,
        r_y: Scalar,
        pk: G2,
    ) -> Self {
        let mut rng = rand::thread_rng();
        let [x, y, z, k] = *proof_bases();
        let p = G1::generator();
        let pt = G2::generator();
        let sigma = Scalar::rand(&mut rng);
        let rho = Scalar::rand(&mut rng);
        let tau = Scalar::rand(&mut rng);
        let pi = Scalar::rand(&mut rng);
        let r_u = Scalar::rand(&mut rng);
        let r_v = Scalar::rand(&mut rng);
        let r_w = Scalar::rand(&mut rng);
        let r_sigma = Scalar::rand(&mut rng);
        let r_rho = Scalar::rand(&mut rng);
        let r_delta_sigma = Scalar::rand(&mut rng);
        let r_delta_rho = Scalar::rand(&mut rng);
        let inverse = witness.d.inverse();
        #[cfg(not(test))]
        let inverse = inverse.expect("non-membership witness requires d != 0");
        // Permit the malicious-prover regression to build an invalid d=0 transcript.
        #[cfg(test)]
        let inverse = inverse.unwrap_or(Scalar::zero());
        let proof = NonMembershipProof {
            e_c: witness.c + z.mul(sigma + rho),
            e_d: p.mul(witness.d) + k.mul(tau),
            e_d_inv: p.mul(inverse) + k.mul(pi),
            t_sigma: x.mul(sigma),
            t_rho: y.mul(rho),
            s_u: Scalar::zero(),
            s_v: Scalar::zero(),
            s_w: Scalar::zero(),
            s_sigma: Scalar::zero(),
            s_rho: Scalar::zero(),
            s_delta_sigma: Scalar::zero(),
            s_delta_rho: Scalar::zero(),
        };
        let commitments = Commitments {
            r_a: p.mul(r_u) + k.mul(r_v),
            r_b: proof.e_d_inv.mul(r_u) + k.mul(r_w),
            r_e: Bls12_381::pairing(proof.e_c, pt).mul(r_y)
                - Bls12_381::pairing(z, pt).mul(r_delta_sigma + r_delta_rho)
                - Bls12_381::pairing(z, pk).mul(r_sigma + r_rho)
                - Bls12_381::pairing(k, pt).mul(r_v),
            r_sigma: x.mul(r_sigma),
            r_rho: y.mul(r_rho),
            r_delta_sigma: proof.t_sigma.mul(r_y) - x.mul(r_delta_sigma),
            r_delta_rho: proof.t_rho.mul(r_y) - y.mul(r_delta_rho),
        };
        Self {
            proof,
            sigma,
            rho,
            tau,
            pi,
            delta_sigma: identifier * sigma,
            delta_rho: identifier * rho,
            d: witness.d,
            r_u,
            r_v,
            r_w,
            r_sigma,
            r_rho,
            r_delta_sigma,
            r_delta_rho,
            commitments,
        }
    }

    pub(crate) fn append_to_transcript(&self, hasher: &mut Sha256, value: G1, pk: G2) {
        self.proof
            .append_to_transcript(hasher, value, pk, &self.commitments);
    }

    pub(crate) fn commitment_fields(&self) -> NonMembershipProof {
        self.proof.clone()
    }

    pub(crate) fn respond(mut self, challenge: Scalar) -> NonMembershipProof {
        self.proof.s_u = self.r_u + challenge * self.d;
        self.proof.s_v = self.r_v + challenge * self.tau;
        self.proof.s_w = self.r_w - challenge * self.d * self.pi;
        self.proof.s_sigma = self.r_sigma + challenge * self.sigma;
        self.proof.s_rho = self.r_rho + challenge * self.rho;
        self.proof.s_delta_sigma = self.r_delta_sigma + challenge * self.delta_sigma;
        self.proof.s_delta_rho = self.r_delta_rho + challenge * self.delta_rho;
        self.proof
    }
}

impl NonMembershipProof {
    pub(crate) fn append_reconstructed(
        &self,
        hasher: &mut Sha256,
        value: G1,
        pk: G2,
        c: Scalar,
        s_y: Scalar,
    ) {
        let [x, y, z, k] = *proof_bases();
        let p = G1::generator();
        let pt = G2::generator();
        let commitments = Commitments {
            r_a: p.mul(self.s_u) + k.mul(self.s_v) - self.e_d.mul(c),
            r_b: self.e_d_inv.mul(self.s_u) + k.mul(self.s_w) - p.mul(c),
            r_e: Bls12_381::pairing(self.e_c, pt.mul(s_y) + pk.mul(c))
                - Bls12_381::pairing(z, pt).mul(self.s_delta_sigma + self.s_delta_rho)
                - Bls12_381::pairing(z, pk).mul(self.s_sigma + self.s_rho)
                - Bls12_381::pairing(k, pt).mul(self.s_v)
                + (Bls12_381::pairing(self.e_d, pt) - Bls12_381::pairing(value, pt)).mul(c),
            r_sigma: x.mul(self.s_sigma) - self.t_sigma.mul(c),
            r_rho: y.mul(self.s_rho) - self.t_rho.mul(c),
            r_delta_sigma: self.t_sigma.mul(s_y) - x.mul(self.s_delta_sigma),
            r_delta_rho: self.t_rho.mul(s_y) - y.mul(self.s_delta_rho),
        };
        self.append_to_transcript(hasher, value, pk, &commitments);
    }

    fn append_to_transcript(&self, hasher: &mut Sha256, value: G1, pk: G2, r: &Commitments) {
        hasher.update(b"VB2022_NON_MEMBERSHIP_V1");
        for point in [
            value,
            self.e_c,
            self.e_d,
            self.e_d_inv,
            self.t_sigma,
            self.t_rho,
            r.r_a,
            r.r_b,
            r.r_sigma,
            r.r_rho,
            r.r_delta_sigma,
            r.r_delta_rho,
        ] {
            append(hasher, &point);
        }
        append(hasher, &pk);
        append(hasher, &r.r_e);
    }
}

fn append<T: CanonicalSerialize>(hasher: &mut Sha256, value: &T) {
    let mut bytes = Vec::new();
    value
        .serialize_compressed(&mut bytes)
        .expect("serialize proof transcript");
    hasher.update(bytes);
}

fn proof_bases() -> &'static [G1; 4] {
    static BASES: OnceLock<[G1; 4]> = OnceLock::new();
    BASES.get_or_init(|| {
        type H = MapToCurveBasedHasher<G1, DefaultFieldHasher<Sha256, 128>, WBMap<Config>>;
        let hash =
            H::new(b"ZKMANDATE_VB2022_G1_XMD:SHA-256_SSWU_RO_").expect("hash-to-curve setup");
        [b"X", b"Y", b"Z", b"K"].map(|label| hash.hash(label).expect("hash-to-curve").into_group())
    })
}

fn nonzero_scalar(rng: &mut impl rand::Rng) -> Scalar {
    loop {
        let s = Scalar::rand(rng);
        if !s.is_zero() {
            return s;
        }
    }
}

// For each maximal prime power q dividing Fr::MODULUS - 1, store
// (exponent (p-1)/q, q/prime). A root raised to q/prime must be != 1.
// The factorization is 2^32 * 3 * 11 * 19 * 10177 * 125527 * 859267 *
// 906349^2 * 2508409 * 2529403 * 52437899 * 254760293^2.
const INITIAL_ROOT_EXPONENTS: &[([u64; 4], u64)] = &[
    (
        [
            0xfffe5bfeffffffff,
            0x9a1d80553bda402,
            0x299d7d483339d808,
            0x73eda753,
        ],
        2147483648,
    ),
    (
        [
            0x5555555500000000,
            0x713f36abaaaa1eaa,
            0x66689d580335f2ac,
            0x26a48d1bb889d46d,
        ],
        1,
    ),
    (
        [
            0x45d1745d00000000,
            0x1ee2b1d1ba2e6574,
            0xd61c8800bb0eb68c,
            0xa89f7f04999f41d,
        ],
        1,
    ),
    (
        [
            0xd79435e500000000,
            0x11e18f5e79434835,
            0xb1da9f94a230f06c,
            0x619fb553815c339,
        ],
        1,
    ),
    (
        [
            0x905017bf00000000,
            0x493bd62f0a299b16,
            0xb17f3d0bf3056626,
            0x2ea88c64c8fb8,
        ],
        1,
    ),
    (
        [
            0x48495e9900000000,
            0xb737ef243e031886,
            0xa36a677a9b5b8dda,
            0x3c86504a1f91,
        ],
        1,
    ),
    (
        [
            0xbce6edd500000000,
            0xdf9daa6ac02e94e9,
            0x79835b9d4a08c8b4,
            0x8d78125d75c,
        ],
        1,
    ),
    (
        [
            0xb26dc62700000000,
            0x82f30c744caba516,
            0x5cb03735abfa2ea1,
            0x9b2aac,
        ],
        906349,
    ),
    (
        [
            0x52b6bc3700000000,
            0xb65f86c851eb506a,
            0x3b1b5cd6f3c893fb,
            0x3075fb3adcb,
        ],
        1,
    ),
    (
        [
            0x6756794d00000000,
            0xd8723956566d3a14,
            0xcb5822fe1d39df,
            0x300f030e9e0,
        ],
        1,
    ),
    (
        [
            0xbb9a13dd00000000,
            0x50f6f26ee230ebff,
            0x2196da0733fe1576,
            0x251733863f,
        ],
        1,
    ),
    (
        [
            0xbca9499700000000,
            0xc9f1b1914356b5a9,
            0xb545f0d087b8c661,
            0x80,
        ],
        254760293,
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialization_uses_required_roots_and_hides_the_empty_digest() {
        let acc = Accumulator::with_witness_capacity(16);
        assert_eq!(acc.initial_elements.len(), 17);
        assert_ne!(acc.current_val, G1::generator());
        for (value, &(_, proper_divisor)) in acc.initial_elements.iter().zip(INITIAL_ROOT_EXPONENTS)
        {
            assert_ne!((-*value).pow([proper_divisor]), Scalar::one());
        }
    }

    #[test]
    fn revocation_refresh_and_duplicate_addition() {
        let mut acc = Accumulator::with_witness_capacity(16);
        let id = Scalar::from(41u64);
        let mut wit = acc.create_non_membership_witness(id).unwrap();
        assert!(Accumulator::verify_non_membership(
            acc.current_val,
            acc.pk,
            &wit,
            id
        ));
        let old = acc.current_val;
        let revoked = Scalar::from(42u64);
        assert!(acc.add(revoked));
        assert!(!Accumulator::verify_non_membership(
            acc.current_val,
            acc.pk,
            &wit,
            id
        ));
        assert!(wit.update_on_addition(id, revoked, old));
        assert!(Accumulator::verify_non_membership(
            acc.current_val,
            acc.pk,
            &wit,
            id
        ));
        let unchanged = acc.current_val;
        assert!(!acc.add(revoked));
        assert_eq!(unchanged, acc.current_val);
        assert!(acc.create_non_membership_witness(revoked).is_none());
        let old = acc.current_val;
        assert!(acc.add(id));
        assert!(!wit.update_on_addition(id, id, old));
        assert!(!Accumulator::verify_non_membership(
            acc.current_val,
            acc.pk,
            &wit,
            id
        ));
        assert!(acc.create_non_membership_witness(id).is_none());
    }

    #[test]
    fn zero_d_and_wrong_identifier_are_rejected() {
        let mut acc = Accumulator::with_witness_capacity(16);
        let id = Scalar::from(71u64);
        let mut wit = acc.create_non_membership_witness(id).unwrap();
        assert!(!Accumulator::verify_non_membership(
            acc.current_val,
            acc.pk,
            &wit,
            id + Scalar::one()
        ));
        wit.d = Scalar::zero();
        assert!(!Accumulator::verify_non_membership(
            acc.current_val,
            acc.pk,
            &wit,
            id
        ));
    }

    #[test]
    fn distinct_witness_issuance_is_bounded_but_refresh_is_allowed() {
        let mut acc = Accumulator::with_witness_capacity(16);
        for id in 100..116 {
            assert!(acc
                .create_non_membership_witness(Scalar::from(id))
                .is_some());
        }
        assert!(acc
            .create_non_membership_witness(Scalar::from(116u64))
            .is_none());
        assert!(acc
            .create_non_membership_witness(Scalar::from(100u64))
            .is_some());
    }
}
