use zkmandate_core::{
    Accumulator, Prover, Verifier, ThresholdCommittee, Issuer, User
};
use ark_bls12_381::{Fr as Scalar, G1Projective as G1};
use ark_ff::UniformRand;
// use ark_ec::Group; // Optional, removing to reduce warnings
use rand::thread_rng;

fn main() {
    let mut rng = thread_rng();
    println!("============================================================");
    println!("   MCP System Full Workflow Experiment (Authentic Logic)    ");
    println!("============================================================\n");

    // ==========================================
    // [1] System Setup
    // ==========================================
    println!("[1] System Setup & Identity Creation");
    
    // 1.1 Issuer Setup
    let issuer = Issuer::new(2);
    println!("    -> Issuer initialized.");

    // 1.2 User Data
    let sk_u = Scalar::rand(&mut rng);
    let attr1 = Scalar::from(19950101u64);
    let attr2 = Scalar::from(1u64);
    
    println!("    -> User Attributes: sk=[HIDDEN], attr1={}, attr2={}", 19950101, 1);

    let mut user = User::new(sk_u, vec![attr1, attr2]);
    
    // 1.3 Regulator
    let mut acc = Accumulator::new();
    let committee = ThresholdCommittee::new(3, 2);
    println!("    -> Regulator & Accumulator initialized.\n");

    // ==========================================
    // [2] Blind Credential Issuance
    // ==========================================
    println!("[2] Blind Credential Issuance");
    
    let req = user.prepare_issuance_request(&issuer.pk);
    println!("    -> User: Generated Blind Commitment B' and Proof pi_0.");

    let resp = issuer.issue_blind_credential(req).expect("Issuance failed");
    println!("    -> Issuer: Verified pi_0 and issued Blind Credential.");

    if user.finalize_credential(resp, &issuer.pk) {
        println!("    -> User: Unblinded credential and verified Pairing Check.");
        println!("       Result: Valid BBS+ Signature obtained.");
    } else {
        panic!("!!! User failed to verify the issued credential !!!");
    }

    if let Some(cred) = &user.cred {
        acc.add(cred.e);
    }
    let cred_e = user.cred.as_ref().unwrap().e;
    let acc_witness = acc.create_witness(cred_e);
    println!("    -> Blockchain: User credential ID added to Accumulator.\n");

    // ==========================================
    // [3] Mandate Generation (Client Side)
    // ==========================================
    println!("[3] Mandate Generation (Private Mandate)");
    
    let scope = b"netflix_payment_scope";
    let intent_hash = Scalar::from(123456789u64); 
    let k_index = 1u64; // Adding k=1 for the first request
    
    // Generate Mandate Proof
    let (proof, _) = Prover::create_mandate(
        &user,
        scope,
        intent_hash,
        k_index,
        committee.pk,
        &issuer.pk,
        acc_witness.clone(),
        acc.pk,
        acc.current_val,
    );
    println!("    -> Client: Generated ZK-SoK Mandate (CRLN + Audit + BBS+ Proof).\n");

    // ==========================================
    // [4] Access Verification (Server Side)
    // ==========================================
    println!("[4] Access Verification");
    
    let valid = Verifier::verify(
        &proof, 
        scope, 
        committee.pk,
        issuer.pk.h_vec.clone(), 
        issuer.pk.h0,           
        acc_witness, 
        acc.pk, 
        acc.current_val,
        issuer.pk.w              
    );
    
    if valid {
        println!("    SUCCESS: Mandate Verified!");
        println!("    [x] Pairing Check Passed (Authenticity)");
        println!("    [x] ZK Constraints Verified (Integrity)");
        println!("    [x] Rate Limit Check Passed (CRLN)");
    } else {
        println!("    FAILURE: Verification Failed.");
        panic!("Test Failed at Verification Step");
    }
    println!("");

    // ==========================================
    // [5] Threshold Recovery
    // ==========================================
    println!("[5] Threshold Identity Recovery (Audit Test)");

    let c1 = proof.c1;
    let c2 = proof.c2;

    let d1 = committee.decrypt_share(0, c1);
    let d2 = committee.decrypt_share(1, c1);

    let recovered_pk = committee.recover_identity(c2, vec![d1, d2], &[0, 1]);
    
    if recovered_pk == user.pk {
        println!("    SUCCESS: Identity Recovered Successfully.");
    } else {
        println!("    FAILURE: Identity Recovery Failed.");
    }

    println!("\n=== Experiment Completed Successfully ===");
}