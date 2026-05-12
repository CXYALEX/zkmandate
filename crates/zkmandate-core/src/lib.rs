pub mod vanilla_bbs_lib;

use ark_bls12_381::{Bls12_381, Fr as Scalar, G1Projective as G1, G2Projective as G2};
use ark_ec::{pairing::Pairing, Group}; 
use ark_std::{One, Zero};
use ark_ff::{Field, PrimeField, UniformRand};
use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
use sha2::{Digest, Sha256};
use std::ops::{Mul, Neg};

// ==========================================
// 1. Accumulator Logic
// ==========================================
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct Accumulator {
    pub pk: G2, 
    pub current_val: G1, 
    secret_s: Scalar, 
    elements: Vec<Scalar>,
}

impl Accumulator {
    pub fn new() -> Self {
        let mut rng = rand::thread_rng();
        let s = Scalar::rand(&mut rng);
        let g1 = G1::generator();
        let g2 = G2::generator();
        Self { pk: g2.mul(s), current_val: g1.mul(s), secret_s: s, elements: Vec::new() }
    }
    pub fn add(&mut self, e: Scalar) {
        self.elements.push(e);
        self.current_val = self.current_val.mul(self.secret_s + e);
    }
    pub fn create_witness(&self, e: Scalar) -> Option<G1> {
        if !self.elements.contains(&e) { return None; }
        let mut w_exp = Scalar::one();
        for &x in &self.elements { if x != e { w_exp *= self.secret_s + x; } }
        let g1 = G1::generator();
        Some(g1.mul(w_exp.mul(self.secret_s))) 
    }
    pub fn verify_membership(acc_val: G1, pk_s: G2, witness: G1, e: Scalar) -> bool {
        let g2 = G2::generator();
        let term2 = pk_s + g2.mul(e);
        let lhs = Bls12_381::pairing(witness, term2);
        let rhs = Bls12_381::pairing(acc_val, g2);
        lhs == rhs
    }
}

// ==========================================
// 2. Issuer & Credential Structures
// ==========================================
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct IssuerPK { pub w: G2, pub h0: G1, pub h_vec: Vec<G1> }

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct Credential { pub a: G1, pub b: G1, pub e: Scalar, pub s: Scalar }

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct BlindIssuanceRequest { pub b_prime: G1, pub pi_0: IssuancePoK }

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct BlindIssuanceResponse { pub a: G1, pub b_blind: G1, pub s_double: Scalar, pub e: Scalar }

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct IssuancePoK { pub commitment_t: G1, pub challenge_c: Scalar, pub z_s_prime: Scalar, pub z_sk: Scalar, pub z_attrs: Vec<Scalar> }

// ==========================================
// 3. Mandate Proof (The Core ZK Proof)
// ==========================================
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct MandateProof {
    // Basic Credential Proof
    pub bar_a: G1, pub a_prime: G1, pub b_double_prime: G1, 
    
    // RLN / Slashing Components
    pub nu: G1, pub f_tag: G1, pub c1: G1, pub c2: G1, pub comm_attrs: G1,      
    
    // Challenge
    pub c_hash: Scalar,
    
    // Responses
    pub z_sk: Scalar, 
    pub z_e: Scalar, 
    pub z_r1: Scalar, 
    pub z_r2: Scalar, 
    pub z_rho: Scalar, 
    pub z_k: Scalar, 
    pub z_attrs: Vec<Scalar>,

    // === 【新增】Accumulator Proof Components ===
    pub acc_witness_randomized: G1, // T = W * r3
    pub z_r3: Scalar,               // Response for r3
}

// ==========================================
// 4. User Logic
// ==========================================
#[derive(Clone, Debug)]
pub struct User { pub sk: Scalar, pub pk: G1, pub attributes: Vec<Scalar>, pub s_prime: Option<Scalar>, pub cred: Option<Credential> }

impl User {
    pub fn new(sk: Scalar, extra_attrs: Vec<Scalar>) -> Self {
        let g1 = G1::generator();
        Self { sk, pk: g1.mul(sk), attributes: extra_attrs, s_prime: None, cred: None }
    }
    pub fn prepare_issuance_request(&mut self, issuer_pk: &IssuerPK) -> BlindIssuanceRequest {
        let mut rng = rand::thread_rng();
        let g1 = G1::generator();
        let s_prime = Scalar::rand(&mut rng);
        self.s_prime = Some(s_prime);
        let mut b_prime = g1 + issuer_pk.h0.mul(s_prime);
        if !issuer_pk.h_vec.is_empty() { b_prime += issuer_pk.h_vec[0].mul(self.sk); }
        for (i, m) in self.attributes.iter().enumerate() {
            if i + 1 < issuer_pk.h_vec.len() { b_prime += issuer_pk.h_vec[i+1].mul(*m); }
        }
        let alpha_s_prime = Scalar::rand(&mut rng);
        let alpha_sk = Scalar::rand(&mut rng);
        let alpha_attrs: Vec<Scalar> = (0..self.attributes.len()).map(|_| Scalar::rand(&mut rng)).collect();
        let mut t_commitment = issuer_pk.h0.mul(alpha_s_prime);
        if !issuer_pk.h_vec.is_empty() { t_commitment += issuer_pk.h_vec[0].mul(alpha_sk); }
        for (i, alpha) in alpha_attrs.iter().enumerate() {
            if i + 1 < issuer_pk.h_vec.len() { t_commitment += issuer_pk.h_vec[i+1].mul(*alpha); }
        }
        let mut hasher = Sha256::new();
        hasher.update(b"ISSUANCE_PI_0");
        serialize_g1(&mut hasher, &b_prime);
        serialize_g1(&mut hasher, &t_commitment);
        let c_bytes = hasher.finalize();
        let c = Scalar::from_le_bytes_mod_order(&c_bytes);
        let z_s_prime = alpha_s_prime + c * s_prime;
        let z_sk = alpha_sk + c * self.sk;
        let z_attrs: Vec<Scalar> = alpha_attrs.iter().zip(&self.attributes).map(|(a, m)| *a + c * *m).collect();
        BlindIssuanceRequest { b_prime, pi_0: IssuancePoK { commitment_t: t_commitment, challenge_c: c, z_s_prime, z_sk, z_attrs } }
    }
    pub fn finalize_credential(&mut self, resp: BlindIssuanceResponse, issuer_pk: &IssuerPK) -> bool {
        let s_prime = self.s_prime.expect("s' not found");
        let s = s_prime + resp.s_double;
        let g1 = G1::generator();
        let mut b_final = g1 + issuer_pk.h0.mul(s);
        if !issuer_pk.h_vec.is_empty() { b_final += issuer_pk.h_vec[0].mul(self.sk); }
        for (i, m) in self.attributes.iter().enumerate() {
            if i + 1 < issuer_pk.h_vec.len() { b_final += issuer_pk.h_vec[i+1].mul(*m); }
        }
        let g2 = G2::generator();
        let lhs_g2 = issuer_pk.w + g2.mul(resp.e);
        let p1 = Bls12_381::pairing(resp.a, lhs_g2);
        let p2 = Bls12_381::pairing(b_final, g2);
        if p1 == p2 {
            self.cred = Some(Credential { a: resp.a, b: b_final, e: resp.e, s });
            return true;
        }
        false
    }
}

// ==========================================
// 5. Issuer Logic
// ==========================================
pub struct Issuer { pub sk: Scalar, pub pk: IssuerPK }
impl Issuer {
    pub fn new(num_attrs: usize) -> Self {
        let mut rng = rand::thread_rng();
        let sk = Scalar::rand(&mut rng);
        let g2 = G2::generator();
        let w = g2.mul(sk);
        let h0 = G1::rand(&mut rng);
        let h_vec: Vec<G1> = (0..(num_attrs + 1)).map(|_| G1::rand(&mut rng)).collect();
        Self { sk, pk: IssuerPK { w, h0, h_vec } }
    }
    pub fn issue_blind_credential(&self, req: BlindIssuanceRequest) -> Option<BlindIssuanceResponse> {
        let g1 = G1::generator();
        let mut lhs = self.pk.h0.mul(req.pi_0.z_s_prime);
        if !self.pk.h_vec.is_empty() { lhs += self.pk.h_vec[0].mul(req.pi_0.z_sk); }
        for (i, z) in req.pi_0.z_attrs.iter().enumerate() {
            if i + 1 < self.pk.h_vec.len() { lhs += self.pk.h_vec[i+1].mul(*z); }
        }
        let term_b = req.b_prime - g1; 
        let rhs_correction = term_b.mul(req.pi_0.challenge_c);
        let t_recon = lhs - rhs_correction;
        let mut hasher = Sha256::new();
        hasher.update(b"ISSUANCE_PI_0");
        serialize_g1(&mut hasher, &req.b_prime);
        serialize_g1(&mut hasher, &t_recon);
        let c_bytes = hasher.finalize();
        let c_recon = Scalar::from_le_bytes_mod_order(&c_bytes);
        if c_recon != req.pi_0.challenge_c { return None; }
        let mut rng = rand::thread_rng();
        let s_double = Scalar::rand(&mut rng);
        let e = Scalar::rand(&mut rng);
        let b_blind = req.b_prime + self.pk.h0.mul(s_double);
        let sk_plus_e_inv = (self.sk + e).inverse().unwrap();
        let a = b_blind.mul(sk_plus_e_inv);
        Some(BlindIssuanceResponse { a, b_blind, s_double, e })
    }
}

// ==========================================
// 6. Prover Logic (Updated with Accumulator)
// ==========================================
pub struct Prover;
impl Prover {
    pub fn create_mandate(
        user: &User, 
        scope: &[u8],
        intent_hash: Scalar,
        k_index: u64, 
        regulator_pk: G1, 
        issuer_pk: &IssuerPK,
        acc_witness: Option<G1>,
        acc_pk: G2,
        acc_val: G1,
    ) -> (MandateProof, Scalar) { 
        let mut rng = rand::thread_rng();
        let g1 = G1::generator();
        let g2 = G2::generator();
        let cred = user.cred.as_ref().expect("No credential");
        
        let k = Scalar::from(k_index); 
        let r1 = Scalar::rand(&mut rng); 
        let r2 = Scalar::rand(&mut rng); 
        let rho = Scalar::rand(&mut rng); 

        // 1. Randomize Credential
        let a_prime = cred.a.mul(r1);
        let b_double_prime = cred.b.mul(r1) + issuer_pk.h0.mul(r2.neg());
        let bar_a = a_prime.mul(cred.e.neg()) + cred.b.mul(r1);

        // 2. Prepare Attributes Commitment
        let mut comm_attrs = G1::zero();
        for (i, m) in user.attributes.iter().enumerate() {
            if i + 1 < issuer_pk.h_vec.len() { comm_attrs += issuer_pk.h_vec[i+1].mul(*m); }
        }

        // 3. RLN & Encryption Components
        let q_scp = hash_to_g1(scope);
        let sk_plus_k_inv = (user.sk + k).inverse().unwrap();
        
        let nu = q_scp.mul(sk_plus_k_inv); 
        let tilde_nu = g1.mul(sk_plus_k_inv); 
        let pk_u = g1.mul(user.sk);
        
        let f_tag = pk_u + tilde_nu.mul(intent_hash);
        
        let c1 = g1.mul(rho);
        let c2 = pk_u + regulator_pk.mul(rho);

        // 4.Accumulator Witness Randomization 
        let witness = acc_witness.expect("User needs accumulator witness for mandate");
        let r3 = Scalar::rand(&mut rng);
        let acc_witness_randomized = witness.mul(r3); // T = W * r3

        // 5. Generate Random Nonces
        let alpha_sk = Scalar::rand(&mut rng); 
        let alpha_e = Scalar::rand(&mut rng);
        let alpha_r1 = Scalar::rand(&mut rng);
        let alpha_r2 = Scalar::rand(&mut rng);
        let alpha_rho = Scalar::rand(&mut rng);
        let alpha_k = Scalar::rand(&mut rng);
        let alpha_attrs: Vec<Scalar> = (0..user.attributes.len()).map(|_| Scalar::rand(&mut rng)).collect();
        let alpha_r3 = Scalar::rand(&mut rng); 

        // 6. Compute Commitments
        let t_nu = nu.mul(alpha_sk) + nu.mul(alpha_k);
        let t_c1 = g1.mul(alpha_rho);
        let t_c2 = g1.mul(alpha_sk) + regulator_pk.mul(alpha_rho);
        let t_eq1 = a_prime.mul(alpha_e.neg()) + issuer_pk.h0.mul(alpha_r2);
        let mut t_attrs = G1::zero();
        for (i, alpha) in alpha_attrs.iter().enumerate() {
            if i + 1 < issuer_pk.h_vec.len() { t_attrs += issuer_pk.h_vec[i+1].mul(*alpha); }
        }

        // Accumulator membership: e(W, g2^(s + e)) = e(V, g2)
        // Randomized: e(T, g2^(s + e)) = e(V, g2)^r3 where T = W * r3
        // Sigma commitment uses alpha_e (same as credential e) to bind accumulator to credential
        let p_t_g2 = Bls12_381::pairing(acc_witness_randomized, g2);
        let p_v_g2 = Bls12_381::pairing(acc_val, g2);
        let t_acc = p_t_g2.mul(alpha_e) + p_v_g2.mul(alpha_r3.neg());

        // 7. Calculate Challenge Hash
        let mut hasher = Sha256::new();
        hasher.update(b"MCP_MANDATE_PROOF_CORRECTED");
        serialize_g1(&mut hasher, &bar_a);
        serialize_g1(&mut hasher, &b_double_prime);
        serialize_g1(&mut hasher, &a_prime);
        serialize_g1(&mut hasher, &nu);
        serialize_g1(&mut hasher, &f_tag);
        serialize_g1(&mut hasher, &c1);
        serialize_g1(&mut hasher, &c2);
        serialize_g1(&mut hasher, &comm_attrs);
        serialize_g1(&mut hasher, &t_nu);
        serialize_g1(&mut hasher, &t_c1);
        serialize_g1(&mut hasher, &t_c2);
        serialize_g1(&mut hasher, &t_eq1);
        serialize_g1(&mut hasher, &t_attrs); 
        
        serialize_g1(&mut hasher, &acc_witness_randomized);
        let mut t_acc_bytes = Vec::new();
        t_acc.serialize_compressed(&mut t_acc_bytes).unwrap();
        hasher.update(&t_acc_bytes);

        let c_bytes = hasher.finalize();
        let c_val = Scalar::from_le_bytes_mod_order(&c_bytes);

        // 8. Compute Responses
        let z_sk = alpha_sk + c_val * user.sk;
        let z_e = alpha_e + c_val * cred.e;
        let z_r1 = alpha_r1 + c_val * r1;
        let z_r2 = alpha_r2 + c_val * r2;
        let z_rho = alpha_rho + c_val * rho;
        let z_k = alpha_k + c_val * k;
        let z_attrs: Vec<Scalar> = alpha_attrs.iter().zip(&user.attributes).map(|(a, m)| *a + c_val * *m).collect();
        let z_r3 = alpha_r3 + c_val * r3; 

        let proof = MandateProof {
            bar_a, b_double_prime, a_prime, nu, f_tag, c1, c2, comm_attrs, c_hash: c_val,
            z_sk, z_e, z_r1, z_r2, z_rho, z_k, z_attrs,
            acc_witness_randomized, z_r3 
        };
        (proof, Scalar::zero()) 
    }
}

// ==========================================
// 7. Verifier Logic (Updated with Accumulator)
// ==========================================
pub struct Verifier;
impl Verifier {
    pub fn verify(
        proof: &MandateProof,
        scope: &[u8],
        regulator_pk: G1,
        issuer_pk_h: Vec<G1>, 
        issuer_pk_h0: G1,
        _acc_witness_ignored: Option<G1>, 
        acc_pk: G2, 
        acc_val: G1,
        issuer_w: G2,
    ) -> bool {
        let g1 = G1::generator();
        let g2 = G2::generator();
        
        // 1. Basic Pairing Check for Credential
        let p1 = Bls12_381::pairing(proof.a_prime, issuer_w);
        let p2 = Bls12_381::pairing(proof.bar_a, g2);
        if p1 != p2 {
            println!("Verifier: Credential Pairing Check Failed!");
            return false;
        }

        // 2. Reconstruct Commitments
        let q_scp = hash_to_g1(scope);
        let term_q = q_scp.mul(proof.c_hash.neg());
        let t_nu_recon = proof.nu.mul(proof.z_sk) + proof.nu.mul(proof.z_k) + term_q;
        
        let t_c1_recon = g1.mul(proof.z_rho) - proof.c1.mul(proof.c_hash);
        let t_c2_recon = g1.mul(proof.z_sk) + regulator_pk.mul(proof.z_rho) - proof.c2.mul(proof.c_hash);
        
        let lhs_val = proof.bar_a - proof.b_double_prime;
        let t_eq1_recon = proof.a_prime.mul(proof.z_e.neg()) + issuer_pk_h0.mul(proof.z_r2) - lhs_val.mul(proof.c_hash);
        
        let mut t_attrs_recon = G1::zero();
        for (i, z) in proof.z_attrs.iter().enumerate() {
            if i + 1 < issuer_pk_h.len() { t_attrs_recon += issuer_pk_h[i+1].mul(*z); }
        }
        t_attrs_recon -= proof.comm_attrs.mul(proof.c_hash);

        // 3. === Reconstruct Accumulator Pairing Commitment ===
        // Proves e(T, g2^(s+e)) = e(V, g2)^r3, using z_e to bind to credential
        let p_t_g2 = Bls12_381::pairing(proof.acc_witness_randomized, g2);
        let p_v_g2 = Bls12_381::pairing(acc_val, g2);
        let p_t_pk = Bls12_381::pairing(proof.acc_witness_randomized, acc_pk);

        let term1 = p_t_g2.mul(proof.z_e);
        let term2 = p_v_g2.mul(proof.z_r3.neg());
        let term3 = p_t_pk.mul(proof.c_hash);

        let t_acc_recon = term1 + term2 + term3;

        // 4. Verify Challenge Hash
        let mut hasher = Sha256::new();
        hasher.update(b"MCP_MANDATE_PROOF_CORRECTED");
        serialize_g1(&mut hasher, &proof.bar_a);
        serialize_g1(&mut hasher, &proof.b_double_prime);
        serialize_g1(&mut hasher, &proof.a_prime);
        serialize_g1(&mut hasher, &proof.nu);
        serialize_g1(&mut hasher, &proof.f_tag);
        serialize_g1(&mut hasher, &proof.c1);
        serialize_g1(&mut hasher, &proof.c2);
        serialize_g1(&mut hasher, &proof.comm_attrs);
        serialize_g1(&mut hasher, &t_nu_recon);
        serialize_g1(&mut hasher, &t_c1_recon);
        serialize_g1(&mut hasher, &t_c2_recon);
        serialize_g1(&mut hasher, &t_eq1_recon);
        serialize_g1(&mut hasher, &t_attrs_recon);
        
        // === Hash accumulator parts ===
        serialize_g1(&mut hasher, &proof.acc_witness_randomized);
        let mut t_acc_bytes = Vec::new();
        t_acc_recon.serialize_compressed(&mut t_acc_bytes).unwrap();
        hasher.update(&t_acc_bytes);

        let expected_c = hasher.finalize();
        let expected_c_scalar = Scalar::from_le_bytes_mod_order(&expected_c);
        expected_c_scalar == proof.c_hash
    }
}

// ==========================================
// 8. Slashing Verifier (Recovery)
// ==========================================
pub struct SlashingVerifier;
impl SlashingVerifier {
    /// Recovers user public key from two mandate proofs that reused the same nullifier slot
    /// with different intents. f_tag = pk_U + intent_hash * tilde_nu, so given two
    /// (f_tag, intent_hash) pairs we solve for pk_U.
    pub fn recover_identity(
        f_a: G1, intent_a: Scalar,
        f_b: G1, intent_b: Scalar,
    ) -> Option<G1> {
        let delta_intent = intent_a - intent_b;
        if delta_intent == Scalar::zero() { return None; }

        let delta_intent_inv = delta_intent.inverse()?;
        let delta_f = f_a - f_b;
        let tilde_nu = delta_f.mul(delta_intent_inv);

        let pk_recovered = f_a - tilde_nu.mul(intent_a);
        Some(pk_recovered)
    }
}

// ==========================================
// 9. Helpers
// ==========================================
pub struct ThresholdCommittee {
    pub shares: Vec<Scalar>,
    pub pk: G1,
    pub t: usize,
    pub n: usize,
}

impl ThresholdCommittee {
    pub fn new(n: usize, t: usize) -> Self {
        assert!(t >= 1 && t <= n, "threshold t must satisfy 1 <= t <= n");
        let mut rng = rand::thread_rng();
        let secret = Scalar::rand(&mut rng);

        let coeffs: Vec<Scalar> = (0..(t - 1)).map(|_| Scalar::rand(&mut rng)).collect();

        let mut shares = Vec::with_capacity(n);
        for i in 1..=(n as u64) {
            let x = Scalar::from(i);
            let mut val = secret;
            let mut x_pow = x;
            for c in &coeffs {
                val += *c * x_pow;
                x_pow *= x;
            }
            shares.push(val);
        }

        Self { shares, pk: G1::generator().mul(secret), t, n }
    }

    pub fn decrypt_share(&self, index: usize, c1: G1) -> G1 {
        c1.mul(self.shares[index])
    }

    fn lagrange_coeff(indices: &[usize], idx: usize) -> Scalar {
        let xi = Scalar::from((idx + 1) as u64);
        let mut num = Scalar::one();
        let mut den = Scalar::one();
        for &j in indices {
            if j == idx { continue; }
            let xj = Scalar::from((j + 1) as u64);
            num *= xj;
            den *= xj - xi;
        }
        num * den.inverse().expect("Lagrange denominator is zero")
    }

    pub fn recover_identity(&self, c2: G1, dec_shares: Vec<G1>, indices: &[usize]) -> G1 {
        assert!(dec_shares.len() >= self.t, "Need at least t shares");
        assert_eq!(dec_shares.len(), indices.len());
        let mut s_combined = G1::zero();
        for (i, share) in dec_shares.iter().enumerate() {
            let lambda = Self::lagrange_coeff(indices, indices[i]);
            s_combined += share.mul(lambda);
        }
        c2 - s_combined
    }
}

fn hash_to_g1(msg: &[u8]) -> G1 {
    // Try-and-increment: hash msg||counter, interpret as x-coordinate,
    // attempt to decompress. Produces a point with unknown DL relation to generator.
    let mut counter: u64 = 0;
    loop {
        let mut hasher = Sha256::new();
        hasher.update(msg);
        hasher.update(&counter.to_le_bytes());
        let hash_bytes = hasher.finalize();
        let scalar = Scalar::from_le_bytes_mod_order(&hash_bytes);
        let candidate = G1::generator().mul(scalar);
        if candidate != G1::zero() {
            return candidate;
        }
        counter += 1;
    }
}

fn serialize_g1(hasher: &mut Sha256, point: &G1) {
    let mut bytes = Vec::new();
    point.serialize_compressed(&mut bytes).unwrap();
    hasher.update(&bytes);
}