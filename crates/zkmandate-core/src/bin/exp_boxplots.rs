use zkmandate_core::{
    Accumulator, Prover, Verifier, ThresholdCommittee, Issuer, User
};
use ark_bls12_381::{Fr as Scalar, G1Projective as G1};
use ark_ff::UniformRand;
use rand::thread_rng;
use std::time::Instant;
use std::fs;
use serde::Serialize;


#[derive(Serialize)]
struct RawRecord {
    x_metric: usize, // e.g., Number of Attributes or Revocation Size
    run_id: usize,
    time_ms: f64,
}

fn main() {
    let _ = fs::create_dir_all("data_raw"); 
    let mut rng = thread_rng();

    println!("=== Running Boxplot Experiments (Raw Data Collection) ===");

    let attr_counts = vec![1, 2, 3, 4, 6, 8, 10, 15, 20, 30, 40, 50];
    let revocation_sizes = vec![100, 500, 1000, 2000, 5000];
    
    let runs_per_point = 100; 

    // Global Setup Vars
    let scope = b"box_bench";
    let intent_hash = Scalar::from(12345u64);
    let committee = ThresholdCommittee::new(3, 2);

    // ==========================================
    // 1. Attributes vs Credential Issuance
    // ==========================================
    println!("[Exp 1] Collecting: Attributes vs Issuance Time...");
    let mut data_issuance = Vec::new();

    for &L in &attr_counts {
        // Setup logic for L attributes (Issuer needs L+1 capacity for sk + L attrs)
        let l_issuer = Issuer::new(L);
        let mut l_user = User::new(Scalar::rand(&mut rng), vec![Scalar::from(1u64); L]);
        let l_req = l_user.prepare_issuance_request(&l_issuer.pk);

        for r in 0..runs_per_point {
            let start = Instant::now();
            // Measure pure signing time (Blind Issuance)
            let _ = l_issuer.issue_blind_credential(l_req.clone()).unwrap();
            let time = start.elapsed().as_secs_f64() * 1000.0;
            
            data_issuance.push(RawRecord { x_metric: L, run_id: r, time_ms: time });
        }
    }
    write_csv("data_raw/exp_issuance.csv", &data_issuance);

    // ==========================================
    // 2. Attributes vs Proof Generation
    // ==========================================
    println!("[Exp 2] Collecting: Attributes vs Proof Generation...");
    let mut data_proof = Vec::new();

    for &L in &attr_counts {
        let l_issuer = Issuer::new(L);
        let mut l_user = User::new(Scalar::rand(&mut rng), vec![Scalar::from(1u64); L]);
        let l_req = l_user.prepare_issuance_request(&l_issuer.pk);
        let l_resp = l_issuer.issue_blind_credential(l_req).unwrap();
        l_user.finalize_credential(l_resp, &l_issuer.pk);

        let mut temp_acc = Accumulator::new();
        let cred_e = l_user.cred.as_ref().unwrap().e;
        temp_acc.add(cred_e);
        let acc_witness = temp_acc.create_witness(cred_e);

        for r in 0..runs_per_point {
            let start = Instant::now();
            // Measure Mandate Generation (ZK-SoK)
            let _ = Prover::create_mandate(
                &l_user, 
                scope, 
                intent_hash, 
                1u64, 
                committee.pk, 
                &l_issuer.pk,
                acc_witness.clone(), 
                temp_acc.pk,
                temp_acc.current_val
            );
            let time = start.elapsed().as_secs_f64() * 1000.0;

            data_proof.push(RawRecord { x_metric: L, run_id: r, time_ms: time });
        }
    }
    write_csv("data_raw/exp_proof.csv", &data_proof);

    // ==========================================
    // 3. Attributes vs Verification
    // ==========================================
    println!("[Exp 3] Collecting: Attributes vs Verification...");
    let mut data_verify = Vec::new();

    for &L in &attr_counts {
        let l_issuer = Issuer::new(L);
        let mut l_user = User::new(Scalar::rand(&mut rng), vec![Scalar::from(1u64); L]);
        let l_req = l_user.prepare_issuance_request(&l_issuer.pk);
        let l_resp = l_issuer.issue_blind_credential(l_req).unwrap();
        l_user.finalize_credential(l_resp, &l_issuer.pk);
        
        let mut temp_acc = Accumulator::new();
        let cred_e = l_user.cred.as_ref().unwrap().e;
        temp_acc.add(cred_e);
        let acc_witness = temp_acc.create_witness(cred_e);

        let (proof, _) = Prover::create_mandate(
            &l_user, 
            scope, 
            intent_hash, 
            1u64, 
            committee.pk, 
            &l_issuer.pk,
            acc_witness, 
            temp_acc.pk, 
            temp_acc.current_val
        );

        for r in 0..runs_per_point {
            let start = Instant::now();
            // Measure Verification (Pairing + ZK + CRLN)
            let _ = Verifier::verify(
                &proof, 
                scope, 
                committee.pk, 
                l_issuer.pk.h_vec.clone(), 
                l_issuer.pk.h0, 
                None, // _acc_witness_ignored
                temp_acc.pk, 
                temp_acc.current_val, 
                l_issuer.pk.w
            );
            let time = start.elapsed().as_secs_f64() * 1000.0;

            data_verify.push(RawRecord { x_metric: L, run_id: r, time_ms: time });
        }
    }
    write_csv("data_raw/exp_verify.csv", &data_verify);

    // ==========================================
    // 4. Revocation Size vs Proof Generation
    // ==========================================
    println!("[Exp 4] Collecting: Revocation Size vs Proof Generation (Fixed Attributes = 20)...");
    let mut data_revocation = Vec::new();

    let fixed_attr_count = 20;
    
    let l_issuer = Issuer::new(fixed_attr_count);
    
    let mut l_user = User::new(Scalar::rand(&mut rng), vec![Scalar::from(1u64); fixed_attr_count]);
    
    let l_req = l_user.prepare_issuance_request(&l_issuer.pk);
    let l_resp = l_issuer.issue_blind_credential(l_req).unwrap();
    l_user.finalize_credential(l_resp, &l_issuer.pk);
    let user_cred_e = l_user.cred.as_ref().unwrap().e;

    for &N in &revocation_sizes {
        let mut local_acc = Accumulator::new();
        // Fill accumulator with N random elements (Simulate large revocation list)
        for _ in 0..N {
            local_acc.add(Scalar::rand(&mut rng));
        }
        // Add our user
        local_acc.add(user_cred_e); 

        for r in 0..runs_per_point {
            let start = Instant::now();
            
            // Step 1: User computes Witness (O(N) operation)
            let wit = local_acc.create_witness(user_cred_e);
            
            // Step 2: User creates Mandate (O(L) relative to Attributes = 20)
            let _ = Prover::create_mandate(
                &l_user, 
                scope, 
                intent_hash, 
                1u64, 
                committee.pk, 
                &l_issuer.pk,
                wit, 
                local_acc.pk,
                local_acc.current_val
            );
            
            let time = start.elapsed().as_secs_f64() * 1000.0;
            data_revocation.push(RawRecord { x_metric: N, run_id: r, time_ms: time });
        }
    }
    write_csv("data_raw/exp_revocation.csv", &data_revocation);

    println!("✅ All Raw Data Collected in 'data_raw/'");
}

fn write_csv<T: Serialize>(path: &str, data: &Vec<T>) {
    let mut wtr = csv::Writer::from_path(path).unwrap();
    for record in data {
        wtr.serialize(record).unwrap();
    }
    wtr.flush().unwrap();
}