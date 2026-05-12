use zkmandate_core::{
    Accumulator, Prover, Verifier, ThresholdCommittee, Issuer, User
};
use zkmandate_core::vanilla_bbs_lib::{
    Issuer as VanillaIssuer, User as VanillaUser,
    VanillaProver, VanillaVerifier
};
use ark_bls12_381::Fr as Scalar;
use ark_ff::{UniformRand, PrimeField};
use ark_serialize::CanonicalSerialize;
use rand::thread_rng;
use sha2::{Digest, Sha256};
use std::fs;
use std::time::Instant;
use serde::Serialize;

#[derive(Serialize)]
struct BaselineRecord {
    scheme: String,
    operation: String,
    avg_ms: f64,
    size_bytes: usize,
    privacy: bool,
    intent_binding: bool,
    rate_limit: bool,
    audit: bool,
    revocation: bool,
}

fn main() {
    let _ = fs::create_dir_all("results/e8_baselines");
    let mut rng = thread_rng();
    let iters = 100;
    let num_attrs = 20;

    println!("=== E8: Baseline Comparison ({} iterations, {} attrs) ===", iters, num_attrs);

    let mut records = Vec::new();

    // ============================================================
    // 1. OAuth baseline (simulated: just HMAC sign + verify)
    // ============================================================
    println!("\n[1] OAuth 2.1 Bearer Token (simulated)");
    {
        let token = "eyJhbGciOiJIUzI1NiJ9.simulated_bearer_token";
        let secret = b"oauth_shared_secret_32bytes!!!!!";

        let mut total_sign = 0u128;
        let mut total_verify = 0u128;

        for _ in 0..iters {
            let start = Instant::now();
            let mut mac = Sha256::new();
            mac.update(secret);
            mac.update(token.as_bytes());
            let _sig = mac.finalize();
            total_sign += start.elapsed().as_nanos() as u128;

            let start = Instant::now();
            let mut mac2 = Sha256::new();
            mac2.update(secret);
            mac2.update(token.as_bytes());
            let _verify = mac2.finalize();
            total_verify += start.elapsed().as_nanos() as u128;
        }

        let avg_sign = total_sign as f64 / iters as f64 / 1_000_000.0;
        let avg_verify = total_verify as f64 / iters as f64 / 1_000_000.0;
        let token_size = token.len() + 32; // token + HMAC

        println!("  Sign:   {:.4} ms, size: {} bytes", avg_sign, token_size);
        println!("  Verify: {:.4} ms", avg_verify);

        records.push(BaselineRecord {
            scheme: "OAuth 2.1".into(), operation: "sign".into(),
            avg_ms: avg_sign, size_bytes: token_size,
            privacy: false, intent_binding: false, rate_limit: false, audit: false, revocation: false,
        });
        records.push(BaselineRecord {
            scheme: "OAuth 2.1".into(), operation: "verify".into(),
            avg_ms: avg_verify, size_bytes: 0,
            privacy: false, intent_binding: false, rate_limit: false, audit: false, revocation: false,
        });
    }

    // ============================================================
    // 2. AP2/EdDSA baseline (simulated: Ed25519-style sign + verify)
    // ============================================================
    println!("\n[2] AP2 EdDSA Mandate (simulated with scalar ops)");
    {
        use ark_bls12_381::G1Projective as G1;
        use ark_ec::Group;
        use std::ops::Mul;

        let sk = Scalar::rand(&mut rng);
        let pk = G1::generator().mul(sk);
        let message = b"intent:list_files:/tmp";

        let mut total_sign = 0u128;
        let mut total_verify = 0u128;

        for _ in 0..iters {
            let start = Instant::now();
            let r = Scalar::rand(&mut rng);
            let cap_r = G1::generator().mul(r);
            let mut hasher = Sha256::new();
            let mut r_bytes = Vec::new();
            cap_r.serialize_compressed(&mut r_bytes).unwrap();
            hasher.update(&r_bytes);
            hasher.update(message);
            let e = Scalar::from_le_bytes_mod_order(&hasher.finalize());
            let s = r + e * sk;
            total_sign += start.elapsed().as_nanos() as u128;

            let start = Instant::now();
            let lhs = G1::generator().mul(s);
            let rhs = cap_r + pk.mul(e);
            let _valid = lhs == rhs;
            total_verify += start.elapsed().as_nanos() as u128;
        }

        let avg_sign = total_sign as f64 / iters as f64 / 1_000_000.0;
        let avg_verify = total_verify as f64 / iters as f64 / 1_000_000.0;
        let sig_size = 48 + 32; // G1 point + scalar

        println!("  Sign:   {:.4} ms, size: {} bytes", avg_sign, sig_size);
        println!("  Verify: {:.4} ms", avg_verify);

        records.push(BaselineRecord {
            scheme: "AP2 EdDSA".into(), operation: "sign".into(),
            avg_ms: avg_sign, size_bytes: sig_size,
            privacy: false, intent_binding: true, rate_limit: false, audit: false, revocation: false,
        });
        records.push(BaselineRecord {
            scheme: "AP2 EdDSA".into(), operation: "verify".into(),
            avg_ms: avg_verify, size_bytes: 0,
            privacy: false, intent_binding: true, rate_limit: false, audit: false, revocation: false,
        });
    }

    // ============================================================
    // 3. Vanilla BBS+ (existing implementation)
    // ============================================================
    println!("\n[3] Vanilla BBS+ (unlinkable, no rate-limit)");
    {
        let v_issuer = VanillaIssuer::new(num_attrs);
        let mut v_user = VanillaUser::new(Scalar::rand(&mut rng), vec![Scalar::from(1u64); num_attrs]);
        let v_req = v_user.prepare_issuance_request(&v_issuer.pk);
        let v_resp = v_issuer.issue_blind_credential(v_req).unwrap();
        v_user.finalize_credential(v_resp, &v_issuer.pk);

        let nonce = b"baseline_nonce";
        let mut total_prove = 0u128;
        let mut total_verify = 0u128;
        let mut proof_size = 0usize;

        for i in 0..iters {
            let start = Instant::now();
            let proof = VanillaProver::create_proof(&v_user, &v_issuer.pk, nonce);
            total_prove += start.elapsed().as_nanos() as u128;

            if i == 0 { proof_size = proof.compressed_size(); }

            let start = Instant::now();
            let _valid = VanillaVerifier::verify(&proof, &v_issuer.pk, nonce);
            total_verify += start.elapsed().as_nanos() as u128;
        }

        let avg_prove = total_prove as f64 / iters as f64 / 1_000_000.0;
        let avg_verify = total_verify as f64 / iters as f64 / 1_000_000.0;

        println!("  Prove:  {:.4} ms, size: {} bytes", avg_prove, proof_size);
        println!("  Verify: {:.4} ms", avg_verify);

        records.push(BaselineRecord {
            scheme: "Vanilla BBS+".into(), operation: "prove".into(),
            avg_ms: avg_prove, size_bytes: proof_size,
            privacy: true, intent_binding: true, rate_limit: false, audit: false, revocation: false,
        });
        records.push(BaselineRecord {
            scheme: "Vanilla BBS+".into(), operation: "verify".into(),
            avg_ms: avg_verify, size_bytes: 0,
            privacy: true, intent_binding: true, rate_limit: false, audit: false, revocation: false,
        });
    }

    // ============================================================
    // 4. zk-mandate (full system)
    // ============================================================
    println!("\n[4] zk-mandate (full protocol)");
    {
        let issuer = Issuer::new(num_attrs);
        let committee = ThresholdCommittee::new(3, 2);
        let mut user = User::new(Scalar::rand(&mut rng), vec![Scalar::from(1u64); num_attrs]);
        let req = user.prepare_issuance_request(&issuer.pk);
        let resp = issuer.issue_blind_credential(req).unwrap();
        user.finalize_credential(resp, &issuer.pk);

        let mut acc = Accumulator::new();
        let cred_e = user.cred.as_ref().unwrap().e;
        acc.add(cred_e);
        let acc_witness = acc.create_witness(cred_e);

        let scope = b"e8_scope";
        let intent = Scalar::from(999u64);
        let mut total_prove = 0u128;
        let mut total_verify = 0u128;
        let mut proof_size = 0usize;

        for i in 0..iters {
            let start = Instant::now();
            let (proof, _) = Prover::create_mandate(
                &user, scope, intent, 1, committee.pk, &issuer.pk,
                acc_witness.clone(), acc.pk, acc.current_val,
            );
            total_prove += start.elapsed().as_nanos() as u128;

            if i == 0 { proof_size = proof.compressed_size(); }

            let start = Instant::now();
            let _valid = Verifier::verify(
                &proof, scope, committee.pk,
                issuer.pk.h_vec.clone(), issuer.pk.h0,
                None, acc.pk, acc.current_val, issuer.pk.w,
            );
            total_verify += start.elapsed().as_nanos() as u128;
        }

        let avg_prove = total_prove as f64 / iters as f64 / 1_000_000.0;
        let avg_verify = total_verify as f64 / iters as f64 / 1_000_000.0;

        println!("  Prove:  {:.4} ms, size: {} bytes", avg_prove, proof_size);
        println!("  Verify: {:.4} ms", avg_verify);

        records.push(BaselineRecord {
            scheme: "zk-mandate".into(), operation: "prove".into(),
            avg_ms: avg_prove, size_bytes: proof_size,
            privacy: true, intent_binding: true, rate_limit: true, audit: true, revocation: true,
        });
        records.push(BaselineRecord {
            scheme: "zk-mandate".into(), operation: "verify".into(),
            avg_ms: avg_verify, size_bytes: 0,
            privacy: true, intent_binding: true, rate_limit: true, audit: true, revocation: true,
        });
    }

    // Write CSV
    let path = "results/e8_baselines/comparison.csv";
    let mut wtr = csv::Writer::from_path(path).unwrap();
    for r in &records { wtr.serialize(r).unwrap(); }
    wtr.flush().unwrap();

    println!("\n=== Comparison Table ===");
    println!("{:<15} {:<10} {:>10} {:>8} {:>5} {:>5} {:>5} {:>5} {:>5}",
        "Scheme", "Op", "Time(ms)", "Size(B)", "Priv", "IntB", "RatL", "Aud", "Rev");
    for r in &records {
        println!("{:<15} {:<10} {:>10.4} {:>8} {:>5} {:>5} {:>5} {:>5} {:>5}",
            r.scheme, r.operation, r.avg_ms, r.size_bytes,
            if r.privacy {"Y"} else {"N"},
            if r.intent_binding {"Y"} else {"N"},
            if r.rate_limit {"Y"} else {"N"},
            if r.audit {"Y"} else {"N"},
            if r.revocation {"Y"} else {"N"},
        );
    }
    println!("\nSaved to {}", path);
}
