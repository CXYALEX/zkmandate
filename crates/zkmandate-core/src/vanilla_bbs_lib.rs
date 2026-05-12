use ark_bls12_381::{Bls12_381, Fr as Scalar, G1Projective as G1, G2Projective as G2};
use ark_ec::{pairing::Pairing, Group}; 
use ark_std::{One, Zero};
use ark_ff::{Field, PrimeField, UniformRand};
use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
use sha2::{Digest, Sha256};
use std::ops::{Mul, Neg};

// ==========================================
// 1. Basic Structures (Standalone)
// ==========================================

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct IssuerPK { 
    pub w: G2, 
    pub h0: G1, 
    pub h_vec: Vec<G1> // h[0] for sk, h[1..] for attributes
}

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct Credential { 
    pub a: G1, 
    pub b: G1, 
    pub e: Scalar, 
    pub s: Scalar 
}

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct BlindIssuanceRequest { 
    pub b_prime: G1, 
    // Simplified PoK for issuance just to make code compile and run issuance logic
    pub challenge_c: Scalar, 
    pub z_s_prime: Scalar,
    pub z_sk: Scalar,
    pub z_attrs: Vec<Scalar>
}

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct BlindIssuanceResponse { 
    pub a: G1, 
    pub b_blind: G1, 
    pub s_double: Scalar, 
    pub e: Scalar 
}

// ==========================================
// 2. User & Issuer Logic
// ==========================================

#[derive(Clone, Debug)]
pub struct User { 
    pub sk: Scalar, 
    pub pk: G1, 
    pub attributes: Vec<Scalar>, 
    pub s_prime: Option<Scalar>, 
    pub cred: Option<Credential> 
}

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
        
        // B' = g1 + h0*s' + h0*sk + sum(hi*mi)
        let mut b_prime = g1 + issuer_pk.h0.mul(s_prime);
        if !issuer_pk.h_vec.is_empty() { 
            b_prime += issuer_pk.h_vec[0].mul(self.sk); 
        }
        for (i, m) in self.attributes.iter().enumerate() {
            if i + 1 < issuer_pk.h_vec.len() { 
                b_prime += issuer_pk.h_vec[i+1].mul(*m); 
            }
        }
        
        // Dummy PoK for Issuance (We focus on Presentation Benchmarks)
        // Just filling with random scalars to simulate data size
        let c = Scalar::rand(&mut rng);
        let z_s = Scalar::rand(&mut rng);
        let z_sk = Scalar::rand(&mut rng);
        let z_attrs: Vec<Scalar> = (0..self.attributes.len()).map(|_| Scalar::rand(&mut rng)).collect();
        
        BlindIssuanceRequest { b_prime, challenge_c: c, z_s_prime: z_s, z_sk, z_attrs }
    }

    pub fn finalize_credential(&mut self, resp: BlindIssuanceResponse, issuer_pk: &IssuerPK) -> bool {
        let s_prime = self.s_prime.expect("s' not found");
        let s = s_prime + resp.s_double;
        
        // Reconstruct B final
        let g1 = G1::generator();
        let mut b_final = g1 + issuer_pk.h0.mul(s);
        if !issuer_pk.h_vec.is_empty() { b_final += issuer_pk.h_vec[0].mul(self.sk); }
        for (i, m) in self.attributes.iter().enumerate() {
            if i + 1 < issuer_pk.h_vec.len() { b_final += issuer_pk.h_vec[i+1].mul(*m); }
        }

        // Verify Signature
        let g2 = G2::generator();
        let lhs_g2 = issuer_pk.w + g2.mul(resp.e); // w + g2*e = g2(sk+e)
        let p1 = Bls12_381::pairing(resp.a, lhs_g2); // e(A, g2(sk+e))
        let p2 = Bls12_381::pairing(b_final, g2);    // e(B, g2)
        
        if p1 == p2 {
            self.cred = Some(Credential { a: resp.a, b: b_final, e: resp.e, s });
            return true;
        }
        false
    }
}

pub struct Issuer { pub sk: Scalar, pub pk: IssuerPK }
impl Issuer {
    pub fn new(num_attrs: usize) -> Self {
        let mut rng = rand::thread_rng();
        let sk = Scalar::rand(&mut rng);
        let g2 = G2::generator();
        let w = g2.mul(sk); // w = g2^sk
        let h0 = G1::rand(&mut rng);
        // h_vec needs to hold: 1 generator for user_sk, plus num_attrs generators
        let h_vec: Vec<G1> = (0..(num_attrs + 1)).map(|_| G1::rand(&mut rng)).collect();
        
        Self { sk, pk: IssuerPK { w, h0, h_vec } }
    }

    pub fn issue_blind_credential(&self, req: BlindIssuanceRequest) -> Option<BlindIssuanceResponse> {
        let mut rng = rand::thread_rng();
        // In simulation, we assume PoK checks pass
        let s_double = Scalar::rand(&mut rng);
        let e = Scalar::rand(&mut rng);
        
        let b_blind = req.b_prime + self.pk.h0.mul(s_double);
        // A = B_blind * (1 / (issuer_sk + e))
        let sk_plus_e_inv = (self.sk + e).inverse().unwrap();
        let a = b_blind.mul(sk_plus_e_inv);
        
        Some(BlindIssuanceResponse { a, b_blind, s_double, e })
    }
}

// ==========================================
// 3. Vanilla BBS+ Logic (Prover & Verifier)
// ==========================================

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct VanillaBbsProof {
    pub bar_a: G1, 
    pub a_prime: G1, 
    pub b_double_prime: G1, 
    pub comm_attrs: G1,    
    pub c_hash: Scalar,     
    
    // ZK Responses
    pub z_sk: Scalar, 
    pub z_e: Scalar, 
    pub z_r1: Scalar, 
    pub z_r2: Scalar, 
    pub z_attrs: Vec<Scalar>, // Responses for all attributes
}

pub struct VanillaProver;
impl VanillaProver {
    pub fn create_proof(
        user: &User, 
        issuer_pk: &IssuerPK,
        nonce: &[u8],
    ) -> VanillaBbsProof { 
        let mut rng = rand::thread_rng();
        let cred = user.cred.as_ref().expect("No credential");
        
        // 1. Randomness
        let r1 = Scalar::rand(&mut rng); 
        let r2 = Scalar::rand(&mut rng); 
        
        // 2. Blind Credential
        // A' = A * r1
        let a_prime = cred.a.mul(r1);
        // B'' = B * r1 - h0 * r2
        let b_double_prime = cred.b.mul(r1) + issuer_pk.h0.mul(r2.neg());
        // bar_A = A' * (-e) + B * r1
        let bar_a = a_prime.mul(cred.e.neg()) + cred.b.mul(r1);

        // 3. Attribute Commitment (Explicitly committing to attributes)
        // comm_attrs = sum( h[i] * m[i] ) for attributes
        let mut comm_attrs = G1::zero();
        for (i, m) in user.attributes.iter().enumerate() {
            // Attributes map to h_vec[1]...h_vec[N]
            if i + 1 < issuer_pk.h_vec.len() { 
                comm_attrs += issuer_pk.h_vec[i+1].mul(*m); 
            }
        }

        // 4. ZK Announcements
        let alpha_sk = Scalar::rand(&mut rng);
        let alpha_e = Scalar::rand(&mut rng);
        let alpha_r1 = Scalar::rand(&mut rng);
        let alpha_r2 = Scalar::rand(&mut rng);
        let alpha_attrs: Vec<Scalar> = (0..user.attributes.len()).map(|_| Scalar::rand(&mut rng)).collect();

        // T_eq1: proves structure of bar_A relative to B''
        // bar_A - B'' = A'(-e) + h0(r2)
        // Commitment: A'(-alpha_e) + h0(alpha_r2)
        let t_eq1 = a_prime.mul(alpha_e.neg()) + issuer_pk.h0.mul(alpha_r2);
        
        // T_attrs: proves knowledge of attributes in comm_attrs
        // Note: Standard BBS+ puts everything in B, here we do Selective Disclosure style structure
        let mut t_attrs = G1::zero();
        for (i, alpha) in alpha_attrs.iter().enumerate() {
            if i + 1 < issuer_pk.h_vec.len() { 
                t_attrs += issuer_pk.h_vec[i+1].mul(*alpha); 
            }
        }

        // 5. Challenge
        let mut hasher = Sha256::new();
        hasher.update(b"VANILLA_BBS_PROOF_LIB");
        hasher.update(nonce);
        serialize_g1(&mut hasher, &bar_a);
        serialize_g1(&mut hasher, &b_double_prime);
        serialize_g1(&mut hasher, &a_prime);
        serialize_g1(&mut hasher, &comm_attrs);
        serialize_g1(&mut hasher, &t_eq1);
        serialize_g1(&mut hasher, &t_attrs); 
        let c_bytes = hasher.finalize();
        let c_val = Scalar::from_le_bytes_mod_order(&c_bytes);

        // 6. Responses
        let z_sk = alpha_sk + c_val * user.sk;
        let z_e = alpha_e + c_val * cred.e;
        let z_r1 = alpha_r1 + c_val * r1;
        let z_r2 = alpha_r2 + c_val * r2;
        let z_attrs: Vec<Scalar> = alpha_attrs.iter().zip(&user.attributes).map(|(a, m)| *a + c_val * *m).collect();

        VanillaBbsProof {
            bar_a, b_double_prime, a_prime, comm_attrs, c_hash: c_val,
            z_sk, z_e, z_r1, z_r2, z_attrs
        }
    }
}

pub struct VanillaVerifier;
impl VanillaVerifier {
    pub fn verify(
        proof: &VanillaBbsProof,
        issuer_pk: &IssuerPK,
        nonce: &[u8],
    ) -> bool {
        let g2 = G2::generator();
        
        // 1. Pairing Check: e(A', w) == e(bar_A, g2)
        // This validates the signature structure without revealing signature
        let p1 = Bls12_381::pairing(proof.a_prime, issuer_pk.w);
        let p2 = Bls12_381::pairing(proof.bar_a, g2);
        if p1 != p2 {
            return false;
        }

        // 2. Reconstruct Commitments
        
        // Reconstruct T_eq1
        // Check: A'(-z_e) + h0(z_r2) - (bar_a - b_double_prime)*c
        let lhs_val = proof.bar_a - proof.b_double_prime;
        let t_eq1_recon = proof.a_prime.mul(proof.z_e.neg()) 
            + issuer_pk.h0.mul(proof.z_r2) 
            - lhs_val.mul(proof.c_hash);

        // Reconstruct T_attrs
        // Check: sum(h_i * z_i) - comm_attrs * c
        let mut t_attrs_recon = G1::zero();
        for (i, z) in proof.z_attrs.iter().enumerate() {
            if i + 1 < issuer_pk.h_vec.len() { 
                t_attrs_recon += issuer_pk.h_vec[i+1].mul(*z); 
            }
        }
        t_attrs_recon -= proof.comm_attrs.mul(proof.c_hash);

        // 3. Hash Check
        let mut hasher = Sha256::new();
        hasher.update(b"VANILLA_BBS_PROOF_LIB");
        hasher.update(nonce);
        serialize_g1(&mut hasher, &proof.bar_a);
        serialize_g1(&mut hasher, &proof.b_double_prime);
        serialize_g1(&mut hasher, &proof.a_prime);
        serialize_g1(&mut hasher, &proof.comm_attrs);
        serialize_g1(&mut hasher, &t_eq1_recon);
        serialize_g1(&mut hasher, &t_attrs_recon);
        let expected_c = hasher.finalize();
        let expected_c_scalar = Scalar::from_le_bytes_mod_order(&expected_c);

        expected_c_scalar == proof.c_hash
    }
}

// Helpers
fn serialize_g1(hasher: &mut Sha256, point: &G1) {
    let mut bytes = Vec::new();
    point.serialize_compressed(&mut bytes).unwrap();
    hasher.update(&bytes);
}