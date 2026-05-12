use zkmandate_core::{
    Accumulator, Prover, Verifier, ThresholdCommittee, Issuer, User
};
use ark_bls12_381::Fr as Scalar;
use ark_ff::UniformRand;
use rand::thread_rng;
use std::fs;
use std::time::Instant;
use serde::Serialize;

#[derive(Serialize)]
struct Record {
    revocation_size: usize,
    run_id: usize,
    witness_gen_ms: f64,
    mandate_gen_ms: f64,
    total_ms: f64,
}

fn main() {
    let _ = fs::create_dir_all("results/e7_revocation_scale");
    let mut rng = thread_rng();

    let sizes = vec![100, 500, 1000, 5000, 10000, 50000, 100000];
    let runs_per = 500;
    let fixed_attrs = 20;

    println!("=== E7: Revocation Scale (up to 100k, {} runs each) ===", runs_per);

    let issuer = Issuer::new(fixed_attrs);
    let committee = ThresholdCommittee::new(3, 2);
    let scope = b"e7_scope";
    let intent = Scalar::from(777u64);

    let mut user = User::new(Scalar::rand(&mut rng), vec![Scalar::from(1u64); fixed_attrs]);
    let req = user.prepare_issuance_request(&issuer.pk);
    let resp = issuer.issue_blind_credential(req).unwrap();
    user.finalize_credential(resp, &issuer.pk);
    let user_e = user.cred.as_ref().unwrap().e;

    let mut records = Vec::new();

    for &n in &sizes {
        println!("  Revocation size: {}...", n);

        let mut acc = Accumulator::new();
        for _ in 0..n {
            acc.add(Scalar::rand(&mut rng));
        }
        acc.add(user_e);

        for run in 0..runs_per {
            let t0 = Instant::now();
            let wit = acc.create_witness(user_e);
            let witness_ms = t0.elapsed().as_secs_f64() * 1000.0;

            let t1 = Instant::now();
            let _ = Prover::create_mandate(
                &user, scope, intent, 1, committee.pk, &issuer.pk,
                wit, acc.pk, acc.current_val,
            );
            let mandate_ms = t1.elapsed().as_secs_f64() * 1000.0;

            records.push(Record {
                revocation_size: n,
                run_id: run,
                witness_gen_ms: witness_ms,
                mandate_gen_ms: mandate_ms,
                total_ms: witness_ms + mandate_ms,
            });
        }
    }

    let path = "results/e7_revocation_scale/scale.csv";
    let mut wtr = csv::Writer::from_path(path).unwrap();
    for r in &records { wtr.serialize(r).unwrap(); }
    wtr.flush().unwrap();

    // Print summary
    println!("\nSummary (mandate_gen_ms only, excludes witness creation):");
    for &n in &sizes {
        let vals: Vec<f64> = records.iter()
            .filter(|r| r.revocation_size == n)
            .map(|r| r.mandate_gen_ms)
            .collect();
        let mean: f64 = vals.iter().sum::<f64>() / vals.len() as f64;
        let variance: f64 = vals.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / vals.len() as f64;
        let cv = variance.sqrt() / mean * 100.0;
        println!("  N={:>6}: mean={:.3} ms, CV={:.2}%", n, mean, cv);
    }

    println!("\nSaved to {}", path);
}
