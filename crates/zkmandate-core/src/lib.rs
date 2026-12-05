pub mod accumulator;
pub mod protocol;
use accumulator::NonMembershipProtocol;
pub use accumulator::{Accumulator, NonMembershipProof, NonMembershipWitness};

use ark_bls12_381::{Bls12_381, Fr as Scalar, G1Projective as G1, G2Projective as G2};
use ark_ec::{
    hashing::{curve_maps::wb::WBMap, map_to_curve_hasher::MapToCurveBasedHasher, HashToCurve},
    pairing::Pairing,
    AffineRepr, Group,
};
use ark_ff::{field_hashers::DefaultFieldHasher, Field, PrimeField, UniformRand};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::{One, Zero};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    sync::{Mutex, OnceLock},
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid credential, witness, parameters, or public statement")]
    InvalidInput,
    #[error("serialization or request encoding is invalid")]
    Encoding,
    #[error("authorization denied: {0}")]
    Authorization(&'static str),
}

pub fn hash_point(domain: &[u8], message: &[u8]) -> G1 {
    type H = MapToCurveBasedHasher<
        G1,
        DefaultFieldHasher<Sha256, 128>,
        WBMap<ark_bls12_381::g1::Config>,
    >;
    H::new(domain)
        .expect("fixed hash-to-curve domain")
        .hash(message)
        .expect("hash to curve")
        .into_group()
}
pub fn identity_base() -> G1 {
    static BASE: OnceLock<G1> = OnceLock::new();
    *BASE.get_or_init(|| {
        hash_point(
            b"ZKMANDATE_V3_IDENTITY_BLS12381G1_XMD:SHA-256_SSWU_RO_",
            b"g",
        )
    })
}
fn hiding_base() -> G1 {
    static BASE: OnceLock<G1> = OnceLock::new();
    *BASE.get_or_init(|| {
        hash_point(
            b"ZKMANDATE_V3_PEDERSEN_BLS12381G1_XMD:SHA-256_SSWU_RO_",
            b"h",
        )
    })
}
pub fn nullifier_base(scope: &[u8]) -> G1 {
    hash_point(
        b"ZKMANDATE_V3_NULLIFIER_BLS12381G1_XMD:SHA-256_SSWU_RO_",
        scope,
    )
}
pub fn trace_base(scope: &[u8]) -> G1 {
    hash_point(b"ZKMANDATE_V3_TRACE_BLS12381G1_XMD:SHA-256_SSWU_RO_", scope)
}
pub fn compressed<T: CanonicalSerialize>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    value
        .serialize_compressed(&mut bytes)
        .expect("serialize to memory");
    bytes
}
pub fn decode_exact<T: CanonicalDeserialize>(bytes: &[u8]) -> Result<T, Error> {
    let mut cursor = bytes;
    let value = T::deserialize_compressed(&mut cursor).map_err(|_| Error::Encoding)?;
    if !cursor.is_empty() {
        return Err(Error::Encoding);
    }
    Ok(value)
}
fn append<T: CanonicalSerialize>(h: &mut Sha256, v: &T) {
    h.update(compressed(v));
}
fn challenge(h: Sha256) -> Scalar {
    Scalar::from_le_bytes_mod_order(&h.finalize())
}
fn nonzero() -> Scalar {
    loop {
        let x = Scalar::rand(&mut rand::thread_rng());
        if !x.is_zero() {
            return x;
        }
    }
}

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct IssuerPK {
    pub w: G2,
    pub h0: G1,
    pub h_vec: Vec<G1>,
}
impl IssuerPK {
    fn valid(&self) -> bool {
        !self.w.is_zero()
            && !self.h0.is_zero()
            && !self.h_vec.is_empty()
            && self.h_vec.iter().all(|p| !p.is_zero())
    }
}
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct Credential {
    pub a: G1,
    pub b: G1,
    pub e: Scalar,
    pub s: Scalar,
}
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct BlindIssuanceRequest {
    pub b_prime: G1,
    pub pk_u: G1,
    pub attributes: Vec<Scalar>,
    pub pi_0: IssuancePoK,
}
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct BlindIssuanceResponse {
    pub a: G1,
    pub b_blind: G1,
    pub s_double: Scalar,
    pub e: Scalar,
}
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct IssuancePoK {
    pub commitment_t: G1,
    pub commitment_pk: G1,
    pub challenge_c: Scalar,
    pub z_s_prime: Scalar,
    pub z_sk: Scalar,
}

#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct Disclosure {
    /// Zero-based index into User::attributes; the secret-key message is never disclosed.
    pub index: u32,
    pub value: Scalar,
}
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct MandateContext {
    pub scope: Vec<u8>,
    pub intent_hash: [u8; 32],
    pub agent_pk: [u8; 32],
    pub disclosed: Vec<Disclosure>,
}
impl MandateContext {
    pub fn new(scope: &[u8], intent_hash: [u8; 32], agent_pk: [u8; 32]) -> Self {
        Self {
            scope: scope.to_vec(),
            intent_hash,
            agent_pk,
            disclosed: Vec::new(),
        }
    }
    pub fn tag_challenge(&self) -> Scalar {
        let mut h = Sha256::new();
        h.update(b"ZKMANDATE_V3_TAG_CHALLENGE");
        h.update(self.intent_hash);
        h.update((self.scope.len() as u64).to_le_bytes());
        h.update(&self.scope);
        h.update(self.agent_pk);
        challenge(h)
    }
    fn valid(&self, count: usize) -> bool {
        !self.scope.is_empty()
            && self.disclosed.iter().all(|d| (d.index as usize) < count)
            && self
                .disclosed
                .windows(2)
                .all(|ds| ds[0].index < ds[1].index)
    }
    fn disclosed_value(&self, index: usize) -> Option<Scalar> {
        self.disclosed
            .iter()
            .find(|d| d.index as usize == index)
            .map(|d| d.value)
    }
}

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct MandateProof {
    pub bar_a: G1,
    pub a_prime: G1,
    pub b_double_prime: G1,
    pub nu: G1,
    pub f_tag: G1,
    pub c1: G1,
    pub c2: G1,
    /// Fresh Pedersen commitment to sk+k; never reveals J_scope/(sk+k).
    pub inverse_commitment: G1,
    pub c_hash: Scalar,
    pub z_sk: Scalar,
    pub z_e: Scalar,
    pub z_r1_inv: Scalar,
    pub z_s: Scalar,
    pub z_r2: Scalar,
    pub z_rho: Scalar,
    pub z_k: Scalar,
    pub z_inverse: Scalar,
    pub z_blind: Scalar,
    pub z_product_blind: Scalar,
    pub z_attrs: Vec<Scalar>,
    pub non_membership: NonMembershipProof,
}

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct User {
    pub sk: Scalar,
    pub pk: G1,
    pub attributes: Vec<Scalar>,
    pub s_prime: Option<Scalar>,
    pub cred: Option<Credential>,
}
fn issuance_challenge(pk: &IssuerPK, req: &BlindIssuanceRequest, t: G1, t_pk: G1) -> Scalar {
    let mut h = Sha256::new();
    h.update(b"ZKMANDATE_V3_ISSUANCE");
    append(&mut h, pk);
    append(&mut h, &req.b_prime);
    append(&mut h, &req.pk_u);
    append(&mut h, &req.attributes);
    append(&mut h, &t);
    append(&mut h, &t_pk);
    challenge(h)
}
impl User {
    pub fn new(sk: Scalar, attributes: Vec<Scalar>) -> Self {
        Self {
            sk,
            pk: identity_base() * sk,
            attributes,
            s_prime: None,
            cred: None,
        }
    }
    pub fn prepare_issuance_request(&mut self, pk: &IssuerPK) -> BlindIssuanceRequest {
        assert!(pk.valid() && pk.h_vec.len() == self.attributes.len() + 1 && !self.sk.is_zero());
        let mut rng = rand::thread_rng();
        let s = Scalar::rand(&mut rng);
        self.s_prime = Some(s);
        let mut b = G1::generator() + pk.h0 * s + pk.h_vec[0] * self.sk;
        for (h, m) in pk.h_vec[1..].iter().zip(&self.attributes) {
            b += *h * *m;
        }
        let a_s = Scalar::rand(&mut rng);
        let a_sk = Scalar::rand(&mut rng);
        let t = pk.h0 * a_s + pk.h_vec[0] * a_sk;
        let t_pk = identity_base() * a_sk;
        let mut req = BlindIssuanceRequest {
            b_prime: b,
            pk_u: self.pk,
            attributes: self.attributes.clone(),
            pi_0: IssuancePoK {
                commitment_t: t,
                commitment_pk: t_pk,
                challenge_c: Scalar::zero(),
                z_s_prime: Scalar::zero(),
                z_sk: Scalar::zero(),
            },
        };
        let c = issuance_challenge(pk, &req, t, t_pk);
        req.pi_0.challenge_c = c;
        req.pi_0.z_s_prime = a_s + c * s;
        req.pi_0.z_sk = a_sk + c * self.sk;
        req
    }
    pub fn finalize_credential(&mut self, response: BlindIssuanceResponse, pk: &IssuerPK) -> bool {
        if !pk.valid() || pk.h_vec.len() != self.attributes.len() + 1 || response.a.is_zero() {
            return false;
        }
        let Some(s_prime) = self.s_prime else {
            return false;
        };
        let s = s_prime + response.s_double;
        let mut b = G1::generator() + pk.h0 * s + pk.h_vec[0] * self.sk;
        for (h, m) in pk.h_vec[1..].iter().zip(&self.attributes) {
            b += *h * *m;
        }
        if response.b_blind != b
            || Bls12_381::pairing(response.a, pk.w + G2::generator() * response.e)
                != Bls12_381::pairing(b, G2::generator())
        {
            return false;
        }
        self.cred = Some(Credential {
            a: response.a,
            b,
            e: response.e,
            s,
        });
        self.s_prime = None;
        true
    }
}
pub struct Issuer {
    pub sk: Scalar,
    pub pk: IssuerPK,
    records: Mutex<BTreeMap<Vec<u8>, Vec<Scalar>>>,
}
impl Issuer {
    pub fn new(num_attrs: usize) -> Self {
        let sk = nonzero();
        let w = G2::generator() * sk;
        let seed = compressed(&w);
        let h0 = hash_point(
            b"ZKMANDATE_V3_BBS_GENERATORS",
            &[seed.as_slice(), b"h0"].concat(),
        );
        let h_vec = (0..num_attrs + 1)
            .map(|i| {
                hash_point(
                    b"ZKMANDATE_V3_BBS_GENERATORS",
                    &[seed.as_slice(), b"message", &(i as u64).to_le_bytes()].concat(),
                )
            })
            .collect();
        Self {
            sk,
            pk: IssuerPK { w, h0, h_vec },
            records: Mutex::new(BTreeMap::new()),
        }
    }
    pub fn from_keys(sk: Scalar, pk: IssuerPK) -> Result<Self, Error> {
        if !pk.valid() || sk.is_zero() || G2::generator() * sk != pk.w {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            sk,
            pk,
            records: Mutex::new(BTreeMap::new()),
        })
    }
    /// `verified_attrs` and `verified_pk` must come from issuer-side enrollment checks.
    pub fn issue_blind_credential(
        &self,
        req: BlindIssuanceRequest,
        verified_attrs: &[Scalar],
        verified_pk: G1,
    ) -> Option<BlindIssuanceResponse> {
        if !self.pk.valid()
            || req.pk_u.is_zero()
            || req.pk_u != verified_pk
            || req.attributes != verified_attrs
            || verified_attrs.len() + 1 != self.pk.h_vec.len()
        {
            return None;
        }
        let c = req.pi_0.challenge_c;
        let mut public = G1::generator();
        for (h, m) in self.pk.h_vec[1..].iter().zip(verified_attrs) {
            public += *h * *m;
        }
        let t = self.pk.h0 * req.pi_0.z_s_prime + self.pk.h_vec[0] * req.pi_0.z_sk
            - (req.b_prime - public) * c;
        let t_pk = identity_base() * req.pi_0.z_sk - verified_pk * c;
        if t != req.pi_0.commitment_t
            || t_pk != req.pi_0.commitment_pk
            || issuance_challenge(&self.pk, &req, t, t_pk) != c
        {
            return None;
        }
        let mut rng = rand::thread_rng();
        let s_double = Scalar::rand(&mut rng);
        let e = loop {
            let e = nonzero();
            if !(self.sk + e).is_zero() {
                break e;
            }
        };
        let b_blind = req.b_prime + self.pk.h0 * s_double;
        let a = b_blind * (self.sk + e).inverse()?;
        self.records
            .lock()
            .ok()?
            .entry(compressed(&verified_pk))
            .or_default()
            .push(e);
        Some(BlindIssuanceResponse {
            a,
            b_blind,
            s_double,
            e,
        })
    }
    pub fn revocation_identifiers(&self, pk_u: G1) -> Vec<Scalar> {
        self.records
            .lock()
            .expect("issuer records lock")
            .get(&compressed(&pk_u))
            .cloned()
            .unwrap_or_default()
    }
}

fn transcript_start(
    context: &MandateContext,
    pk: &IssuerPK,
    regulator_pk: G1,
    proof: &MandateProof,
    commitments: &[G1],
) -> Sha256 {
    let mut h = Sha256::new();
    h.update(b"ZKMANDATE_EQ8_V3_NO_RANGE");
    append(&mut h, context);
    append(&mut h, pk);
    append(&mut h, &regulator_pk);
    for point in [
        proof.bar_a,
        proof.b_double_prime,
        proof.a_prime,
        proof.nu,
        proof.f_tag,
        proof.c1,
        proof.c2,
        proof.inverse_commitment,
    ] {
        append(&mut h, &point);
    }
    for point in commitments {
        append(&mut h, point);
    }
    h
}
#[derive(Default)]
struct ProverFault {
    #[cfg(test)]
    tag: Option<G1>,
    #[cfg(test)]
    nullifier: Option<G1>,
    #[cfg(test)]
    inverse_offset: Option<Scalar>,
    #[cfg(test)]
    skip_witness_check: bool,
    #[cfg(test)]
    cipher_identity: Option<G1>,
    #[cfg(test)]
    cipher_c1: Option<G1>,
}
pub struct Prover;
impl Prover {
    #[allow(clippy::too_many_arguments)]
    pub fn create_mandate(
        user: &User,
        context: &MandateContext,
        k_index: u64,
        regulator_pk: G1,
        pk: &IssuerPK,
        witness: Option<NonMembershipWitness>,
        acc_pk: G2,
        acc_val: G1,
    ) -> (MandateProof, Scalar) {
        (
            Self::try_create_mandate(
                user,
                context,
                k_index,
                regulator_pk,
                pk,
                witness,
                acc_pk,
                acc_val,
            )
            .expect("valid mandate inputs"),
            Scalar::zero(),
        )
    }
    #[allow(clippy::too_many_arguments)]
    pub fn try_create_mandate(
        user: &User,
        context: &MandateContext,
        k_index: u64,
        regulator_pk: G1,
        pk: &IssuerPK,
        witness: Option<NonMembershipWitness>,
        acc_pk: G2,
        acc_val: G1,
    ) -> Result<MandateProof, Error> {
        Self::build(
            user,
            context,
            k_index,
            regulator_pk,
            pk,
            witness,
            acc_pk,
            acc_val,
            ProverFault::default(),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn build(
        user: &User,
        context: &MandateContext,
        k_index: u64,
        regulator_pk: G1,
        pk: &IssuerPK,
        witness: Option<NonMembershipWitness>,
        acc_pk: G2,
        acc_val: G1,
        _fault: ProverFault,
    ) -> Result<MandateProof, Error> {
        let cred = user.cred.as_ref().ok_or(Error::InvalidInput)?;
        if !pk.valid()
            || pk.h_vec.len() != user.attributes.len() + 1
            || !context.valid(user.attributes.len())
            || user.sk.is_zero()
            || regulator_pk.is_zero()
            || acc_pk.is_zero()
            || acc_val.is_zero()
            || user.pk != identity_base() * user.sk
            || context
                .disclosed
                .iter()
                .any(|d| user.attributes[d.index as usize] != d.value)
        {
            return Err(Error::InvalidInput);
        }
        let witness = witness.ok_or(Error::InvalidInput)?;
        let valid_witness = Accumulator::verify_non_membership(acc_val, acc_pk, &witness, cred.e);
        #[cfg(test)]
        let valid_witness = valid_witness || _fault.skip_witness_check;
        if !valid_witness {
            return Err(Error::InvalidInput);
        }
        let k = Scalar::from(k_index);
        let inverse = (user.sk + k).inverse().ok_or(Error::InvalidInput)?;
        #[cfg(test)]
        let inverse = inverse + _fault.inverse_offset.unwrap_or(Scalar::zero());
        let mut rng = rand::thread_rng();
        let r1 = nonzero();
        let r2 = Scalar::rand(&mut rng);
        let rho = nonzero();
        let blind = Scalar::rand(&mut rng);
        let product_blind = -inverse * blind;
        let g = identity_base();
        let h = hiding_base();
        let p = G1::generator();
        let a_prime = cred.a * r1;
        let b_double_prime = cred.b * r1 - pk.h0 * r2;
        let bar_a = -a_prime * cred.e + cred.b * r1;
        let nu = nullifier_base(&context.scope) * inverse;
        #[cfg(test)]
        let nu = _fault.nullifier.unwrap_or(nu);
        let f_tag = user.pk + trace_base(&context.scope) * (context.tag_challenge() * inverse);
        #[cfg(test)]
        let f_tag = _fault.tag.unwrap_or(f_tag);
        let c1 = g * rho;
        #[cfg(test)]
        let c1 = _fault.cipher_c1.unwrap_or(c1);
        let c2 = user.pk + regulator_pk * rho;
        #[cfg(test)]
        let c2 = _fault
            .cipher_identity
            .map(|pk| pk + regulator_pk * rho)
            .unwrap_or(c2);
        let inverse_commitment = p * (user.sk + k) + h * blind;
        let r1_inv = r1.inverse().unwrap();
        let s_hidden = cred.s - r2 * r1_inv;
        let a_sk = Scalar::rand(&mut rng);
        let a_e = Scalar::rand(&mut rng);
        let a_ri = Scalar::rand(&mut rng);
        let a_s = Scalar::rand(&mut rng);
        let a_r2 = Scalar::rand(&mut rng);
        let a_rho = Scalar::rand(&mut rng);
        let a_k = Scalar::rand(&mut rng);
        let a_inv = Scalar::rand(&mut rng);
        let a_blind = Scalar::rand(&mut rng);
        let a_product = Scalar::rand(&mut rng);
        let hidden: Vec<usize> = (0..user.attributes.len())
            .filter(|i| context.disclosed_value(*i).is_none())
            .collect();
        let a_attrs: Vec<Scalar> = hidden.iter().map(|_| Scalar::rand(&mut rng)).collect();
        let t_attrs = hidden
            .iter()
            .zip(&a_attrs)
            .fold(G1::zero(), |acc, (i, a)| acc + pk.h_vec[i + 1] * a);
        let commitments = [
            -a_prime * a_e + pk.h0 * a_r2,
            b_double_prime * a_ri - pk.h0 * a_s - pk.h_vec[0] * a_sk - t_attrs,
            // Shared sk,k tie this hiding commitment to the credential and nullifier.
            p * (a_sk + a_k) + h * a_blind,
            // p = v*A + w*h, w=-v*blind, proves v*(sk+k)=1.
            inverse_commitment * a_inv + h * a_product,
            nullifier_base(&context.scope) * a_inv,
            g * a_sk + trace_base(&context.scope) * (context.tag_challenge() * a_inv),
            g * a_rho,
            g * a_sk + regulator_pk * a_rho,
        ];
        let nm = NonMembershipProtocol::new(witness, cred.e, a_e, acc_pk);
        let mut proof = MandateProof {
            bar_a,
            a_prime,
            b_double_prime,
            nu,
            f_tag,
            c1,
            c2,
            inverse_commitment,
            c_hash: Scalar::zero(),
            z_sk: Scalar::zero(),
            z_e: Scalar::zero(),
            z_r1_inv: Scalar::zero(),
            z_s: Scalar::zero(),
            z_r2: Scalar::zero(),
            z_rho: Scalar::zero(),
            z_k: Scalar::zero(),
            z_inverse: Scalar::zero(),
            z_blind: Scalar::zero(),
            z_product_blind: Scalar::zero(),
            z_attrs: Vec::new(),
            non_membership: nm.commitment_fields(),
        };
        let mut hash = transcript_start(context, pk, regulator_pk, &proof, &commitments);
        nm.append_to_transcript(&mut hash, acc_val, acc_pk);
        let c = challenge(hash);
        proof.c_hash = c;
        proof.z_sk = a_sk + c * user.sk;
        proof.z_e = a_e + c * cred.e;
        proof.z_r1_inv = a_ri + c * r1_inv;
        proof.z_s = a_s + c * s_hidden;
        proof.z_r2 = a_r2 + c * r2;
        proof.z_rho = a_rho + c * rho;
        proof.z_k = a_k + c * k;
        proof.z_inverse = a_inv + c * inverse;
        proof.z_blind = a_blind + c * blind;
        proof.z_product_blind = a_product + c * product_blind;
        proof.z_attrs = hidden
            .iter()
            .zip(&a_attrs)
            .map(|(i, a)| *a + c * user.attributes[*i])
            .collect();
        proof.non_membership = nm.respond(c);
        Ok(proof)
    }
}
pub struct Verifier;
impl Verifier {
    #[allow(clippy::too_many_arguments)]
    pub fn verify(
        proof: &MandateProof,
        context: &MandateContext,
        regulator_pk: G1,
        h_vec: Vec<G1>,
        h0: G1,
        _unused: Option<NonMembershipWitness>,
        acc_pk: G2,
        acc_val: G1,
        issuer_w: G2,
    ) -> bool {
        let pk = IssuerPK {
            w: issuer_w,
            h0,
            h_vec,
        };
        if !pk.valid()
            || !context.valid(pk.h_vec.len() - 1)
            || proof.a_prime.is_zero()
            || proof.nu.is_zero()
            || proof.c1.is_zero()
            || regulator_pk.is_zero()
            || acc_pk.is_zero()
            || acc_val.is_zero()
            || proof.z_attrs.len() + context.disclosed.len() + 1 != pk.h_vec.len()
        {
            return false;
        }
        if Bls12_381::pairing(proof.a_prime, issuer_w)
            != Bls12_381::pairing(proof.bar_a, G2::generator())
        {
            return false;
        }
        let c = proof.c_hash;
        let g = identity_base();
        let p = G1::generator();
        let h = hiding_base();
        let mut public = p;
        let mut hidden_responses = G1::zero();
        let mut zs = proof.z_attrs.iter();
        for (i, hi) in pk.h_vec[1..].iter().enumerate() {
            if let Some(m) = context.disclosed_value(i) {
                public += *hi * m;
            } else {
                hidden_responses += *hi * *zs.next().unwrap();
            }
        }
        let commitments = [
            -proof.a_prime * proof.z_e + h0 * proof.z_r2 - (proof.bar_a - proof.b_double_prime) * c,
            proof.b_double_prime * proof.z_r1_inv
                - h0 * proof.z_s
                - pk.h_vec[0] * proof.z_sk
                - hidden_responses
                - public * c,
            p * (proof.z_sk + proof.z_k) + h * proof.z_blind - proof.inverse_commitment * c,
            proof.inverse_commitment * proof.z_inverse + h * proof.z_product_blind - p * c,
            nullifier_base(&context.scope) * proof.z_inverse - proof.nu * c,
            g * proof.z_sk
                + trace_base(&context.scope) * (context.tag_challenge() * proof.z_inverse)
                - proof.f_tag * c,
            g * proof.z_rho - proof.c1 * c,
            g * proof.z_sk + regulator_pk * proof.z_rho - proof.c2 * c,
        ];
        let mut hash = transcript_start(context, &pk, regulator_pk, proof, &commitments);
        proof
            .non_membership
            .append_reconstructed(&mut hash, acc_val, acc_pk, c, proof.z_e);
        challenge(hash) == c
    }
}
pub struct SlashingVerifier;
impl SlashingVerifier {
    /// Caller must first verify both records and require identical scope and nullifier.
    pub fn recover_identity(f_a: G1, c_a: Scalar, f_b: G1, c_b: Scalar) -> Option<G1> {
        let inverse = (c_a - c_b).inverse()?;
        Some(f_a - (f_a - f_b) * (inverse * c_a))
    }
    pub fn recover_verified(
        a: &MandateProof,
        context_a: &MandateContext,
        b: &MandateProof,
        context_b: &MandateContext,
        pk: &IssuerPK,
        regulator: G1,
        acc_pk: G2,
        acc_val: G1,
    ) -> Option<G1> {
        if context_a.scope != context_b.scope || a.nu != b.nu {
            return None;
        }
        for (proof, ctx) in [(a, context_a), (b, context_b)] {
            if !Verifier::verify(
                proof,
                ctx,
                regulator,
                pk.h_vec.clone(),
                pk.h0,
                None,
                acc_pk,
                acc_val,
                pk.w,
            ) {
                return None;
            }
        }
        Self::recover_identity(
            a.f_tag,
            context_a.tag_challenge(),
            b.f_tag,
            context_b.tag_challenge(),
        )
    }
}

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct DecryptionShare {
    pub index: u32,
    pub value: G1,
    pub t_base: G1,
    pub t_cipher: G1,
    pub response: Scalar,
}
pub struct ThresholdCommittee {
    /// Local setup fixture. Each participant must retain only its own share in deployment.
    pub shares: Vec<Scalar>,
    pub pk: G1,
    pub public_shares: Vec<G1>,
    pub t: usize,
    pub n: usize,
}
impl ThresholdCommittee {
    /// Local Shamir setup; this is not a networked DKG ceremony.
    pub fn new(n: usize, t: usize) -> Self {
        assert!(t >= 1 && t <= n);
        let mut rng = rand::thread_rng();
        let secret = nonzero();
        let coeffs: Vec<Scalar> = (1..t).map(|_| Scalar::rand(&mut rng)).collect();
        let shares: Vec<Scalar> = (1..=n)
            .map(|i| {
                let x = Scalar::from(i as u64);
                let mut pow = x;
                let mut val = secret;
                for c in &coeffs {
                    val += *c * pow;
                    pow *= x;
                }
                val
            })
            .collect();
        let public_shares = shares.iter().map(|s| identity_base() * s).collect();
        Self {
            shares,
            pk: identity_base() * secret,
            public_shares,
            t,
            n,
        }
    }
    pub fn decrypt_share(&self, index: usize, c1: G1) -> G1 {
        c1 * self.shares[index]
    }
    fn share_challenge(&self, c1: G1, share: &DecryptionShare) -> Scalar {
        let mut h = Sha256::new();
        h.update(b"ZKMANDATE_V3_THRESHOLD_DLEQ");
        append(&mut h, &self.pk);
        append(&mut h, &share.index);
        append(&mut h, &self.public_shares[share.index as usize]);
        append(&mut h, &c1);
        append(&mut h, &share.value);
        append(&mut h, &share.t_base);
        append(&mut h, &share.t_cipher);
        challenge(h)
    }
    pub fn decrypt_share_proven(&self, index: usize, c1: G1) -> Result<DecryptionShare, Error> {
        if index >= self.n || c1.is_zero() {
            return Err(Error::InvalidInput);
        }
        let r = nonzero();
        let mut share = DecryptionShare {
            index: index as u32,
            value: c1 * self.shares[index],
            t_base: identity_base() * r,
            t_cipher: c1 * r,
            response: Scalar::zero(),
        };
        share.response = r + self.share_challenge(c1, &share) * self.shares[index];
        Ok(share)
    }
    pub fn verify_share(&self, c1: G1, share: &DecryptionShare) -> bool {
        if share.index as usize >= self.n || self.public_shares.len() != self.n || c1.is_zero() {
            return false;
        }
        let c = self.share_challenge(c1, share);
        identity_base() * share.response
            == share.t_base + self.public_shares[share.index as usize] * c
            && c1 * share.response == share.t_cipher + share.value * c
    }
    fn lagrange(indices: &[usize], index: usize) -> Option<Scalar> {
        let xi = Scalar::from((index + 1) as u64);
        let mut num = Scalar::one();
        let mut den = Scalar::one();
        for j in indices {
            if *j != index {
                let xj = Scalar::from((j + 1) as u64);
                num *= xj;
                den *= xj - xi;
            }
        }
        Some(num * den.inverse()?)
    }
    pub fn recover_verified(
        &self,
        c1: G1,
        c2: G1,
        shares: &[DecryptionShare],
    ) -> Result<G1, Error> {
        let indices: Vec<usize> = shares.iter().map(|s| s.index as usize).collect();
        if shares.len() < self.t
            || shares.len() > self.n
            || indices
                .iter()
                .enumerate()
                .any(|(i, j)| indices[..i].contains(j))
            || shares.iter().any(|s| !self.verify_share(c1, s))
        {
            return Err(Error::InvalidInput);
        }
        let public = indices
            .iter()
            .try_fold(G1::zero(), |acc, i| {
                Some(acc + self.public_shares[*i] * Self::lagrange(&indices, *i)?)
            })
            .ok_or(Error::InvalidInput)?;
        if public != self.pk {
            return Err(Error::InvalidInput);
        }
        let sum = shares
            .iter()
            .try_fold(G1::zero(), |acc, s| {
                Some(acc + s.value * Self::lagrange(&indices, s.index as usize)?)
            })
            .ok_or(Error::InvalidInput)?;
        Ok(c2 - sum)
    }
    /// Arithmetic helper for benchmarks with locally trusted shares. Use recover_verified on received shares.
    pub fn recover_identity(&self, c2: G1, shares: Vec<G1>, indices: &[usize]) -> G1 {
        assert!(shares.len() >= self.t && shares.len() <= self.n && shares.len() == indices.len());
        assert!(indices
            .iter()
            .enumerate()
            .all(|(i, j)| *j < self.n && !indices[..i].contains(j)));
        c2 - shares.iter().zip(indices).fold(G1::zero(), |acc, (s, i)| {
            acc + *s * Self::lagrange(indices, *i).unwrap()
        })
    }
}

#[cfg(test)]
mod equation8_tests {
    use super::*;
    use protocol::{
        bench_context, intent_digest, match_intent, new_agent_key, MandateBlock, PublicParameters,
        ServerPolicy,
    };
    use serde_json::json;
    struct Fixture {
        issuer: Issuer,
        user: User,
        acc: Accumulator,
        witness: NonMembershipWitness,
        committee: ThresholdCommittee,
        ctx: MandateContext,
    }
    impl Fixture {
        fn new() -> Self {
            let issuer = Issuer::new(2);
            let mut user = User::new(
                Scalar::from(123u64),
                vec![Scalar::from(7u64), Scalar::from(8u64)],
            );
            let req = user.prepare_issuance_request(&issuer.pk);
            let response = issuer
                .issue_blind_credential(req, &user.attributes, user.pk)
                .unwrap();
            assert!(user.finalize_credential(response, &issuer.pk));
            let mut acc = Accumulator::with_witness_capacity(16);
            let witness = acc
                .create_non_membership_witness(user.cred.as_ref().unwrap().e)
                .unwrap();
            Self {
                issuer,
                user,
                acc,
                witness,
                committee: ThresholdCommittee::new(3, 2),
                ctx: bench_context(b"server:read:epoch1", Scalar::from(9u64)),
            }
        }
        fn prove(&self, fault: ProverFault) -> MandateProof {
            Prover::build(
                &self.user,
                &self.ctx,
                1,
                self.committee.pk,
                &self.issuer.pk,
                Some(self.witness),
                self.acc.pk,
                self.acc.current_val,
                fault,
            )
            .unwrap()
        }
        fn verify(&self, p: &MandateProof, ctx: &MandateContext) -> bool {
            Verifier::verify(
                p,
                ctx,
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
    fn canonical_intent_is_order_independent_and_rejects_floats() {
        let a = serde_json::from_str(r#"{"tool":"read","arguments":{"a":1,"b":2}}"#).unwrap();
        let b = serde_json::from_str(r#"{"arguments":{"b":2,"a":1},"tool":"read"}"#).unwrap();
        assert_eq!(intent_digest(&a).unwrap(), intent_digest(&b).unwrap());
        assert!(intent_digest(&json!({"tool":"read","arguments":{"amount":1.5}})).is_err());
    }
    #[test]
    fn proof_size_tracks_only_the_number_of_hidden_attributes() {
        let mut f = Fixture::new();
        let p = f.prove(ProverFault::default());
        assert_eq!(compressed(&p).len(), 1208 + 32 * f.user.attributes.len());
        f.ctx.disclosed.push(Disclosure {
            index: 0,
            value: f.user.attributes[0],
        });
        let disclosed = f.prove(ProverFault::default());
        assert_eq!(compressed(&p).len() - compressed(&disclosed).len(), 32);
    }
    #[test]
    fn honest_proof_and_context_binding() {
        let f = Fixture::new();
        let p = f.prove(ProverFault::default());
        assert!(f.verify(&p, &f.ctx));
        let mut ctx = f.ctx.clone();
        ctx.intent_hash[0] ^= 1;
        assert!(!f.verify(&p, &ctx));
        let mut ctx = f.ctx.clone();
        ctx.agent_pk[0] ^= 1;
        assert!(!f.verify(&p, &ctx));
        let mut ctx = f.ctx.clone();
        ctx.scope.push(1);
        assert!(!f.verify(&p, &ctx));
        let mut bytes = compressed(&p);
        bytes.push(0);
        assert!(decode_exact::<MandateProof>(&bytes).is_err());
    }
    #[test]
    fn malicious_tag_chosen_before_fiat_shamir_is_rejected() {
        let f = Fixture::new();
        let p = f.prove(ProverFault {
            tag: Some(G1::generator() * Scalar::from(73u64)),
            ..Default::default()
        });
        assert!(!f.verify(&p, &f.ctx));
    }
    #[test]
    fn malicious_nullifier_chosen_before_fiat_shamir_is_rejected() {
        let f = Fixture::new();
        let p = f.prove(ProverFault {
            nullifier: Some(G1::generator() * Scalar::from(73u64)),
            ..Default::default()
        });
        assert!(!f.verify(&p, &f.ctx));
    }
    #[test]
    fn independent_inverse_cannot_bypass_shared_sk_and_k() {
        let f = Fixture::new();
        let p = f.prove(ProverFault {
            inverse_offset: Some(Scalar::one()),
            ..Default::default()
        });
        assert!(!f.verify(&p, &f.ctx));
    }
    #[test]
    fn ciphertext_for_another_identity_or_another_nonce_is_rejected() {
        let f = Fixture::new();
        let p = f.prove(ProverFault {
            cipher_identity: Some(identity_base() * Scalar::from(72u64)),
            ..Default::default()
        });
        assert!(!f.verify(&p, &f.ctx));
        let p = f.prove(ProverFault {
            cipher_c1: Some(identity_base() * Scalar::from(71u64)),
            ..Default::default()
        });
        assert!(!f.verify(&p, &f.ctx));
    }
    #[test]
    fn independent_scope_bases_and_legacy_public_key_extraction_fail() {
        let f = Fixture::new();
        let p = f.prove(ProverFault::default());
        assert_ne!(nullifier_base(&f.ctx.scope), trace_base(&f.ctx.scope));
        let mut h = Sha256::new();
        h.update(&f.ctx.scope);
        h.update(0u64.to_le_bytes());
        let known = challenge(h);
        assert_ne!(nullifier_base(&f.ctx.scope), G1::generator() * known);
        assert_ne!(
            p.f_tag - p.nu * (f.ctx.tag_challenge() * known.inverse().unwrap()),
            f.user.pk
        );
        let mut other = f.ctx.clone();
        other.scope = b"other-server:read:epoch1".to_vec();
        let q = Prover::create_mandate(
            &f.user,
            &other,
            1,
            f.committee.pk,
            &f.issuer.pk,
            Some(f.witness),
            f.acc.pk,
            f.acc.current_val,
        )
        .0;
        assert_ne!(p.nu, q.nu);
        assert_ne!(p.inverse_commitment, q.inverse_commitment);
    }
    #[test]
    fn selective_disclosure_is_bound_to_issued_attributes() {
        let mut f = Fixture::new();
        f.ctx.disclosed.push(Disclosure {
            index: 0,
            value: Scalar::from(7u64),
        });
        let p = f.prove(ProverFault::default());
        assert_eq!(p.z_attrs.len(), 1);
        assert!(f.verify(&p, &f.ctx));
        let mut wrong = f.ctx.clone();
        wrong.disclosed[0].value += Scalar::one();
        assert!(!f.verify(&p, &wrong));
        let mut wrong = f.ctx.clone();
        wrong.disclosed.push(wrong.disclosed[0].clone());
        assert!(!f.verify(&p, &wrong));
        let p2 = f.prove(ProverFault::default());
        assert_ne!(p.inverse_commitment, p2.inverse_commitment);
    }
    #[test]
    fn issuer_rejects_unverified_role_and_mismatched_identity() {
        let issuer = Issuer::new(1);
        let mut user = User::new(Scalar::from(5u64), vec![Scalar::from(999u64)]);
        let req = user.prepare_issuance_request(&issuer.pk);
        assert!(issuer
            .issue_blind_credential(req.clone(), &[Scalar::from(7u64)], user.pk)
            .is_none());
        assert!(issuer
            .issue_blind_credential(
                req.clone(),
                &user.attributes,
                identity_base() * Scalar::from(6u64)
            )
            .is_none());
        let response = issuer
            .issue_blind_credential(req, &user.attributes, user.pk)
            .unwrap();
        assert_eq!(issuer.revocation_identifiers(user.pk), vec![response.e]);
        assert!(user.finalize_credential(response, &issuer.pk));
    }
    #[test]
    fn forged_zero_nonmembership_and_stolen_witness_are_rejected_by_verifier() {
        let mut f = Fixture::new();
        let id = f.user.cred.as_ref().unwrap().e;
        assert!(f.acc.add(id));
        // An adversarial prover skips local validation. Verifier must enforce the relation itself.
        f.witness = NonMembershipWitness {
            c: G1::generator(),
            d: Scalar::zero(),
        };
        let p = f.prove(ProverFault {
            skip_witness_check: true,
            ..Default::default()
        });
        assert!(!f.verify(&p, &f.ctx));
        f.witness = f
            .acc
            .create_non_membership_witness(id + Scalar::one())
            .unwrap();
        let p = f.prove(ProverFault {
            skip_witness_check: true,
            ..Default::default()
        });
        assert!(!f.verify(&p, &f.ctx));
    }
    #[test]
    fn trace_works_only_for_same_scope_nullifier_and_different_challenges() {
        let f = Fixture::new();
        let a = f.prove(ProverFault::default());
        let mut ctx = f.ctx.clone();
        ctx.intent_hash[0] ^= 1;
        let b = Prover::create_mandate(
            &f.user,
            &ctx,
            1,
            f.committee.pk,
            &f.issuer.pk,
            Some(f.witness),
            f.acc.pk,
            f.acc.current_val,
        )
        .0;
        assert_eq!(
            SlashingVerifier::recover_verified(
                &a,
                &f.ctx,
                &b,
                &ctx,
                &f.issuer.pk,
                f.committee.pk,
                f.acc.pk,
                f.acc.current_val
            ),
            Some(f.user.pk)
        );
        assert!(SlashingVerifier::recover_verified(
            &a,
            &f.ctx,
            &a,
            &f.ctx,
            &f.issuer.pk,
            f.committee.pk,
            f.acc.pk,
            f.acc.current_val
        )
        .is_none());
        let b = Prover::create_mandate(
            &f.user,
            &ctx,
            2,
            f.committee.pk,
            &f.issuer.pk,
            Some(f.witness),
            f.acc.pk,
            f.acc.current_val,
        )
        .0;
        assert!(SlashingVerifier::recover_verified(
            &a,
            &f.ctx,
            &b,
            &ctx,
            &f.issuer.pk,
            f.committee.pk,
            f.acc.pk,
            f.acc.current_val
        )
        .is_none());
    }
    #[test]
    fn threshold_shares_require_distinct_valid_participants() {
        let f = Fixture::new();
        let p = f.prove(ProverFault::default());
        let a = f.committee.decrypt_share_proven(0, p.c1).unwrap();
        let b = f.committee.decrypt_share_proven(2, p.c1).unwrap();
        assert_eq!(
            f.committee
                .recover_verified(p.c1, p.c2, &[a.clone(), b.clone()])
                .unwrap(),
            f.user.pk
        );
        assert!(f
            .committee
            .recover_verified(p.c1, p.c2, &[a.clone(), a.clone()])
            .is_err());
        assert!(f
            .committee
            .recover_verified(p.c1, p.c2, &[a.clone()])
            .is_err());
        let mut bad = b;
        bad.value += G1::generator();
        assert!(f.committee.recover_verified(p.c1, p.c2, &[a, bad]).is_err());
    }
    #[test]
    fn agent_signature_intent_action_and_outer_fields_are_checked() {
        let mut f = Fixture::new();
        let key = new_agent_key();
        let action = json!({"name":"read_file","arguments":{"path":"/workspace/a"}});
        let intent = json!({"tool":"read_file","arguments":action["arguments"]});
        f.ctx.agent_pk = key.verifying_key().to_bytes();
        f.ctx.intent_hash = intent_digest(&intent).unwrap();
        let p = f.prove(ProverFault::default());
        let mut block = MandateBlock::new(&p, &f.ctx, intent);
        let params = PublicParameters {
            issuer: f.issuer.pk.clone(),
            regulator_pk: f.committee.pk,
            acc_pk: f.acc.pk,
            acc_val: f.acc.current_val,
        };
        let policy = ServerPolicy {
            scope: String::from_utf8(f.ctx.scope.clone()).unwrap(),
            tools: vec!["read_file".into()],
            required_attributes: vec![],
        };
        block.sign(&action, &key).unwrap();
        assert!(block.verify(&action, &params, &policy).is_ok());
        let wrong = json!({"name":"delete_file","arguments":{"path":"/workspace/a"}});
        assert!(block.verify(&wrong, &params, &policy).is_err());
        let mut changed = block.clone();
        changed.nullifier = "changed".into();
        changed.sign(&action, &key).unwrap();
        assert!(changed.verify(&action, &params, &policy).is_err());
        let mut changed = block.clone();
        changed.intent = json!({"tool":"read_file"});
        changed.sign(&action, &key).unwrap();
        assert!(changed.verify(&action, &params, &policy).is_err());
        let mut changed = block.clone();
        changed.agent_signature = block.agent_pk.clone();
        assert!(changed.verify(&action, &params, &policy).is_err());
        let wrong_policy = ServerPolicy {
            scope: policy.scope.clone(),
            tools: vec!["read_file".into()],
            required_attributes: vec![protocol::WireDisclosure {
                index: 0,
                value: protocol::b64(&Scalar::from(7u64)),
            }],
        };
        assert!(block.verify(&action, &params, &wrong_policy).is_err());
    }
    #[test]
    fn intent_constraints_reject_bad_parameters_and_unknown_operators() {
        let intent = json!({"tool":"read","constraints":{"path":{"path_prefix":"/workspace"},"n":{"maximum":10}}});
        let good = json!({"name":"read","arguments":{"path":"/workspace/a","n":8}});
        assert!(match_intent(&intent, &good).is_ok());
        for path in [
            "/workspace/../secret",
            "/workspace2/a",
            "relative",
            "/workspace/./a",
            "/workspace\\a",
        ] {
            let mut bad = good.clone();
            bad["arguments"]["path"] = json!(path);
            assert!(match_intent(&intent, &bad).is_err());
        }
        let mut bad = good;
        bad["arguments"]["n"] = json!(11);
        assert!(match_intent(&intent, &bad).is_err());
        assert!(
            match_intent(&json!({"tool":"read","constraints":{"n":{"typo":1}}}), &bad).is_err()
        );
    }
    #[test]
    fn stale_accumulator_digest_invalidates_a_previously_valid_proof() {
        let mut f = Fixture::new();
        let p = f.prove(ProverFault::default());
        assert!(f.verify(&p, &f.ctx));
        assert!(f.acc.add(f.user.cred.as_ref().unwrap().e));
        assert!(!f.verify(&p, &f.ctx));
    }
}
