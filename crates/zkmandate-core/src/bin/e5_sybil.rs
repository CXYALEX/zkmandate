use zkmandate_core::{
    Accumulator, Prover, Verifier, SlashingVerifier, ThresholdCommittee, Issuer, User
};
use ark_bls12_381::Fr as Scalar;
use ark_ff::{UniformRand, PrimeField};
use rand::thread_rng;
use sha2::{Digest, Sha256};
use std::fs;
use std::time::Instant;

fn hash_intent(s: &str) -> Scalar {
    let mut h = Sha256::new();
    h.update(s.as_bytes());
    Scalar::from_le_bytes_mod_order(&h.finalize())
}

fn main() {
    let _ = fs::create_dir_all("results/e5_sybil");
    let mut rng = thread_rng();
    let trials = 1000;
    let rate_limit = 5u64;

    println!("=== E5: Sybil / Rate-Limit Violation ({} trials, L={}) ===", trials, rate_limit);

    let mut successes = 0u32;
    let mut extraction_times = Vec::new();

    for trial in 0..trials {
        let issuer = Issuer::new(2);
        let sk_u = Scalar::rand(&mut rng);
        let mut user = User::new(sk_u, vec![Scalar::from(1u64)]);
        let committee = ThresholdCommittee::new(3, 2);

        let req = user.prepare_issuance_request(&issuer.pk);
        let resp = issuer.issue_blind_credential(req).unwrap();
        user.finalize_credential(resp, &issuer.pk);

        let mut acc = Accumulator::new();
        let cred_e = user.cred.as_ref().unwrap().e;
        acc.add(cred_e);
        let acc_witness = acc.create_witness(cred_e);

        let scope = b"e5_rate_limit_scope";

        let mut stored: Vec<(ark_bls12_381::G1Projective, Scalar, ark_bls12_381::G1Projective)> = Vec::new();
        let mut collision_found = false;

        // Send L requests with k=1..L (different k values)
        for k in 1..=rate_limit {
            let intent = hash_intent(&format!("trial{}_request{}", trial, k));
            let (proof, _) = Prover::create_mandate(
                &user, scope, intent, k, committee.pk, &issuer.pk,
                acc_witness.clone(), acc.pk, acc.current_val,
            );
            stored.push((proof.nu, intent, proof.f_tag));
        }

        // L+1-th request: reuse k=1 with a different intent
        let malicious_intent = hash_intent(&format!("trial{}_malicious", trial));
        let (proof_mal, _) = Prover::create_mandate(
            &user, scope, malicious_intent, 1, committee.pk, &issuer.pk,
            acc_witness.clone(), acc.pk, acc.current_val,
        );

        // Check nullifier collision
        for (stored_nu, stored_intent, stored_f) in &stored {
            if *stored_nu == proof_mal.nu {
                let start = Instant::now();
                let recovered = SlashingVerifier::recover_identity(
                    *stored_f, *stored_intent,
                    proof_mal.f_tag, malicious_intent,
                );
                let elapsed = start.elapsed().as_nanos() as f64 / 1_000_000.0;
                extraction_times.push(elapsed);

                if let Some(pk) = recovered {
                    if pk == user.pk {
                        successes += 1;
                        collision_found = true;
                    }
                }
                break;
            }
        }

        if !collision_found {
            eprintln!("WARNING: no collision detected in trial {}", trial);
        }
    }

    let success_rate = successes as f64 / trials as f64 * 100.0;
    let avg_time: f64 = extraction_times.iter().sum::<f64>() / extraction_times.len() as f64;
    let max_time: f64 = extraction_times.iter().cloned().fold(0.0, f64::max);

    println!("\nResults:");
    println!("  Trials:              {}", trials);
    println!("  Rate limit L:        {}", rate_limit);
    println!("  Identity recovered:  {}/{} ({:.1}%)", successes, trials, success_rate);
    println!("  Avg extraction time: {:.4} ms", avg_time);
    println!("  Max extraction time: {:.4} ms", max_time);

    let json_result = serde_json::json!({
        "experiment": "e5_sybil",
        "trials": trials,
        "rate_limit": rate_limit,
        "successes": successes,
        "success_rate_pct": success_rate,
        "avg_extraction_ms": avg_time,
        "max_extraction_ms": max_time,
    });

    fs::write(
        "results/e5_sybil/results.json",
        serde_json::to_string_pretty(&json_result).unwrap(),
    ).unwrap();

    println!("\nSaved to results/e5_sybil/results.json");
}
