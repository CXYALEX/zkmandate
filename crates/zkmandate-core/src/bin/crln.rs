use zkmandate_core::{
    Accumulator, Prover, Verifier, Issuer, User, SlashingVerifier, ThresholdCommittee
};
use ark_bls12_381::{Fr as Scalar, G1Projective as G1};
use ark_ff::UniformRand;
use rand::thread_rng;

// Helper to get intent hash from a string (simulation)
fn hash_intent(intent: &str) -> Scalar {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(intent.as_bytes());
    let bytes = hasher.finalize();
    // Use from_le_bytes_mod_order as per lib
    use ark_ff::PrimeField;
    Scalar::from_le_bytes_mod_order(&bytes)
}

fn main() {
    let mut rng = thread_rng();
    println!("============================================================");
    println!("   CRLN: Rate-Limiting & Slashing Demonstration             ");
    println!("============================================================\n");

    // [1] Setup
    println!("[1] System Setup");
    let issuer = Issuer::new(2); // sk + 1 attr
    let sk_u = Scalar::rand(&mut rng);
    let mut user = User::new(sk_u, vec![Scalar::from(123u64)]);
    let committee = ThresholdCommittee::new(3, 2);
    
    // Issue Credential
    let req = user.prepare_issuance_request(&issuer.pk);
    let resp = issuer.issue_blind_credential(req).unwrap();
    user.finalize_credential(resp, &issuer.pk);

    // Setup Accumulator
    let mut acc = Accumulator::new();
    let cred_e = user.cred.as_ref().unwrap().e;
    acc.add(cred_e);
    let acc_witness = acc.create_witness(cred_e);
    println!("    User ready with Credential.");

    // Server State: Scope -> { Nullifier -> (IntentHash, F_tag) }
    // Using simple vector scan for demo instead of complicated G1 HashMap
    struct ServerState {
        seen_nullifiers: Vec<(G1, Scalar, G1)>, // (nu, intent_hash, f_tag)
    }
    let mut server = ServerState { seen_nullifiers: Vec::new() };
    let scope = b"api_v1_chat";

    println!("\n[2] Scenario: Honest Usage (Respecting Rate Limit)");
    // User sends 3 requests with k=1, k=2, k=3
    for k in 1..=3 {
        let intent_str = format!("Honest Request #{}", k);
        let intent_hash = hash_intent(&intent_str);
        
        // Generate Mandate with unique k
        let (proof, _) = Prover::create_mandate(
            &user, scope, intent_hash, k, committee.pk, &issuer.pk,
            acc_witness.clone(), acc.pk, acc.current_val,
        );

        // Server Checks
        // 1. ZK Verify
        let valid = Verifier::verify(
            &proof, scope, committee.pk, issuer.pk.h_vec.clone(), issuer.pk.h0,
            None, acc.pk, acc.current_val, issuer.pk.w,
        );
        
        if !valid { panic!("Proof failed!"); }

        // 2. CRLN Check
        let mut collision = false;
        for (stored_nu, _, _) in &server.seen_nullifiers {
            if *stored_nu == proof.nu {
                collision = true; 
                break;
            }
        }

        if !collision {
            server.seen_nullifiers.push((proof.nu, intent_hash, proof.f_tag));
            println!("    [Server] Accepted Request k={} (Intent: '{}')", k, intent_str);
        } else {
            println!("    [Server] REJECTED Request k={}: Duplicate Nullifier!", k);
        }
    }

    println!("\n[3] Scenario: Malicious Usage (Double Spending k)");
    // User attempts to reuse k=2 for a different intent
    let k_reuse = 2; 
    let intent_malicious = "Malicious Request (Reuse k=2)";
    let hash_mal = hash_intent(intent_malicious);

    println!("    [Attacker] Generating Proof reusing k={} for different intent...", k_reuse);
    let (proof_mal, _) = Prover::create_mandate(
        &user, scope, hash_mal, k_reuse, committee.pk, &issuer.pk,
        acc_witness.clone(), acc.pk, acc.current_val,
    );

    // Server Processing
    println!("    [Server] Processing incoming request...");
    
    // Check for collision
    let mut double_spend_detected = false;
    let mut original_record = None;

    for record in &server.seen_nullifiers {
        if record.0 == proof_mal.nu {
            double_spend_detected = true;
            original_record = Some(record.clone());
            println!("    [Server] 🚨 ALERT: Duplicate Nullifier Detected!");
            println!("             New Intent Hash: {:?}", hash_mal);
            println!("             Old Intent Hash: {:?}", record.1);
            break;
        }
    }

    if double_spend_detected {
        let (old_nu, old_hash, old_f) = original_record.unwrap();
        
        println!("\n[4] Execution: Slashing Protocol");
         // Trigger visual aid if possible, simulating the math here
        
        // Recover Identity
        // Inputs: (F_A, c_A) from old, (F_B, c_B) from new
        // Note: The hash in the proof struct is 'c_hash' (Fiat-Shamir challenge), 
        // BUT the Slashing logic uses the INTENT HASH 'c' inside F = pk + c * tilde_nu.
        // We must pass the INTENT HASHES, not the Proof challenges.
        
        let recovered_pk = SlashingVerifier::recover_identity(
            old_f, old_hash,
            proof_mal.f_tag, hash_mal
        );

        if let Some(pk) = recovered_pk {
            println!("    [Slashing] Algebraically recovered Public Key from F tags.");
            
            if pk == user.pk {
                println!("    ✅ SUCCESS: Recovered PK matches User's Real Identity!");
                println!("       User is now BLACKLISTED.");
            } else {
                println!("    ❌ FAILED: Recovered PK does not match.");
            }
        } else {
            println!("    ❌ FAILED: Math error (delta_c is zero?).");
        }
    } else {
        println!("    [Error] Logic error: Collision should have been detected.");
    }
}