use zkmandate_core::vanilla_bbs_lib::{
    Issuer, User, VanillaProver, VanillaVerifier
};
use ark_bls12_381::{Fr as Scalar};
use ark_std::UniformRand;
use ark_serialize::CanonicalSerialize;
use std::time::Instant;

fn main() {
    println!("==================================================");
    println!("Experiment: Vanilla BBS+ (20 Attributes)");
    println!("==================================================");

    // -------------------------------------------------
    // Configuration
    // -------------------------------------------------
    let num_attrs = 20; // Explicitly requested 20 attributes
    println!("Config: Attributes Count = {}", num_attrs);

    // 1. Setup Phase
    println!("--> Setting up Issuer and User...");
    let issuer = Issuer::new(num_attrs);
    
    // User attributes (m_1 ... m_20)
    let mut rng = rand::thread_rng();
    let user_sk = Scalar::rand(&mut rng);
    let attributes: Vec<Scalar> = (0..num_attrs).map(|_| Scalar::rand(&mut rng)).collect();
    
    // Sanity check
    assert_eq!(attributes.len(), 20, "Must have 20 attributes");

    let mut user = User::new(user_sk, attributes.clone());

    // 2. Issuance Phase
    println!("--> Issuing Credential...");
    let req = user.prepare_issuance_request(&issuer.pk);
    let resp = issuer.issue_blind_credential(req).expect("Issuance failed");
    let success = user.finalize_credential(resp, &issuer.pk);
    assert!(success, "Credential finalization failed!");
    println!("    Credential issued successfully.");

    // 3. Benchmarking
    let iterations = 100;
    println!("--> Starting Benchmark ({} iterations)...", iterations);

    let mut total_prove_time = 0u128;
    let mut total_verify_time = 0u128;
    let mut proof_size = 0usize;

    let nonce = b"bench_nonce_20attrs";

    // Warm-up
    let _ = VanillaProver::create_proof(&user, &issuer.pk, nonce);

    for i in 0..iterations {
        // --- Prove ---
        let start_prove = Instant::now();
        let proof = VanillaProver::create_proof(&user, &issuer.pk, nonce);
        total_prove_time += start_prove.elapsed().as_micros();

        if i == 0 {
            proof_size = proof.compressed_size();
        }

        // --- Verify ---
        let start_verify = Instant::now();
        let valid = VanillaVerifier::verify(&proof, &issuer.pk, nonce);
        total_verify_time += start_verify.elapsed().as_micros();

        if !valid {
            panic!("Verification failed at iteration {}", i);
        }
    }

    // 4. Calculate Stats
    let avg_prove = total_prove_time as f64 / iterations as f64 / 1000.0; // ms
    let avg_verify = total_verify_time as f64 / iterations as f64 / 1000.0; // ms

    println!("\n[Results for 20 Attributes]");
    println!("----------------------------------------");
    println!("Proof Size:      {} bytes", proof_size);
    println!("Avg Prove Time:  {:.3} ms", avg_prove);
    println!("Avg Verify Time: {:.3} ms", avg_verify);
    println!("----------------------------------------");
}