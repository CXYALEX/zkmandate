use anyhow::Result;
use serde_json::Value;
use std::io::{self, Read};
use ark_serialize::{CanonicalSerialize, CanonicalDeserialize};
use ark_bls12_381::{Fr as Scalar, G1Projective as G1, G2Projective as G2};
use base64::Engine;

fn engine() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

fn encode_point<T: CanonicalSerialize>(item: &T) -> String {
    let mut bytes = Vec::new();
    item.serialize_compressed(&mut bytes).unwrap();
    engine().encode(&bytes)
}

fn decode_g1(s: &str) -> G1 {
    let bytes = engine().decode(s).expect("invalid base64 for G1");
    G1::deserialize_compressed(&bytes[..]).expect("invalid G1 point")
}

fn decode_g2(s: &str) -> G2 {
    let bytes = engine().decode(s).expect("invalid base64 for G2");
    G2::deserialize_compressed(&bytes[..]).expect("invalid G2 point")
}

fn main() -> Result<()> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;

    let request: Value = serde_json::from_str(&input)?;
    let command = request["command"].as_str().unwrap_or("unknown");

    let response = match command {
        "setup" => handle_setup(&request),
        "issuer_keygen" => handle_issuer_keygen(&request),
        "user_keygen" => handle_user_keygen(&request),
        "setup_registry" => handle_setup_registry(&request),
        "setup_e2e_batch" => handle_setup_e2e_batch(&request),
        "full_mandate" => handle_full_mandate(&request),
        "verify_mandate" => handle_verify_mandate(&request),
        _ => serde_json::json!({"error": format!("unknown command: {}", command)}),
    };

    println!("{}", serde_json::to_string(&response)?);
    Ok(())
}

fn handle_setup(req: &Value) -> Value {
    use zkmandate_core::{Issuer, Accumulator, ThresholdCommittee};

    let num_attrs = req["num_attrs"].as_u64().unwrap_or(20) as usize;
    let issuer = Issuer::new(num_attrs);
    let acc = Accumulator::new();
    let t = req["threshold_t"].as_u64().unwrap_or(2) as usize;
    let n = req["threshold_n"].as_u64().unwrap_or(3) as usize;
    let committee = ThresholdCommittee::new(n, t);

    serde_json::json!({
        "status": "ok",
        "issuer_pk": encode_point(&issuer.pk),
        "issuer_sk": encode_point(&issuer.sk),
        "accumulator_pk": encode_point(&acc.pk),
        "accumulator_val": encode_point(&acc.current_val),
        "committee_pk": encode_point(&committee.pk),
        "num_attrs": num_attrs,
        "threshold": format!("{}-of-{}", t, n),
    })
}

fn handle_issuer_keygen(req: &Value) -> Value {
    use zkmandate_core::Issuer;

    let num_attrs = req["num_attrs"].as_u64().unwrap_or(20) as usize;
    let issuer = Issuer::new(num_attrs);

    serde_json::json!({
        "status": "ok",
        "issuer_pk": encode_point(&issuer.pk),
        "issuer_sk": encode_point(&issuer.sk),
        "num_attrs": num_attrs,
    })
}

fn handle_user_keygen(_req: &Value) -> Value {
    use ark_bls12_381::{Fr as Scalar, G1Projective as G1};
    use ark_ff::UniformRand;
    use ark_ec::Group;
    use std::ops::Mul;

    let mut rng = rand::thread_rng();
    let sk = Scalar::rand(&mut rng);
    let pk = G1::generator().mul(sk);

    serde_json::json!({
        "status": "ok",
        "user_pk": encode_point(&pk),
        "user_sk": encode_point(&sk),
    })
}

/// Simulates on-chain registry: generates issuer keys, accumulator, and regulator committee,
/// then writes the public parameters to a JSON file that both the wallet (CLI) and proxy can read.
fn handle_setup_registry(req: &Value) -> Value {
    use ark_ff::UniformRand;
    use zkmandate_core::{Issuer, Accumulator, ThresholdCommittee};

    let num_attrs = req["num_attrs"].as_u64().unwrap_or(5) as usize;
    let t = req["threshold_t"].as_u64().unwrap_or(2) as usize;
    let n = req["threshold_n"].as_u64().unwrap_or(3) as usize;
    let output_path = req["output"].as_str().unwrap_or("registry.json");

    let issuer = Issuer::new(num_attrs);
    let committee = ThresholdCommittee::new(n, t);
    let acc = Accumulator::new();

    let registry = serde_json::json!({
        "issuer": {
            "sk": encode_point(&issuer.sk),
            "w": encode_point(&issuer.pk.w),
            "h0": encode_point(&issuer.pk.h0),
            "h_vec": issuer.pk.h_vec.iter().map(|h| encode_point(h)).collect::<Vec<_>>(),
            "num_attrs": num_attrs,
        },
        "accumulator": {
            "pk": encode_point(&acc.pk),
            "val": encode_point(&acc.current_val),
        },
        "regulator": {
            "pk": encode_point(&committee.pk),
            "shares": committee.shares.iter().map(|s| encode_point(s)).collect::<Vec<_>>(),
            "t": t,
            "n": n,
        },
    });

    if let Err(e) = std::fs::write(output_path, serde_json::to_string_pretty(&registry).unwrap()) {
        return serde_json::json!({"status": "error", "message": format!("write failed: {}", e)});
    }

    serde_json::json!({"status": "ok", "registry_path": output_path})
}

fn handle_full_mandate(req: &Value) -> Value {
    use ark_ff::{UniformRand, PrimeField};
    use sha2::{Digest, Sha256};
    use zkmandate_core::{Issuer, User, Prover, Accumulator, ThresholdCommittee};

    let mut rng = rand::thread_rng();

    let num_attrs = req["num_attrs"].as_u64().unwrap_or(5) as usize;
    let scope = req["scope"].as_str().unwrap_or("default");
    let intent_str = req.get("intent").map(|v| v.to_string()).unwrap_or_default();
    let k_index = req["k_index"].as_u64().unwrap_or(1);

    let mut hasher = Sha256::new();
    hasher.update(intent_str.as_bytes());
    let intent_hash = Scalar::from_le_bytes_mod_order(&hasher.finalize());

    // Ephemeral params (self-contained demo). For a gateway-verified end-to-end run,
    // use `setup_e2e_batch`, which produces a registry.json and a batch of mandates
    // proven against the SAME accumulator value that the proxy loads.
    let (issuer, mut acc, committee) =
        (Issuer::new(num_attrs), Accumulator::new(), ThresholdCommittee::new(3, 2));

    let attrs: Vec<Scalar> = (0..num_attrs).map(|_| Scalar::rand(&mut rng)).collect();
    let mut user = User::new(Scalar::rand(&mut rng), attrs);

    let issuance_req = user.prepare_issuance_request(&issuer.pk);
    let issuance_resp = match issuer.issue_blind_credential(issuance_req) {
        Some(r) => r,
        None => return serde_json::json!({"status": "error", "message": "issuance failed"}),
    };
    if !user.finalize_credential(issuance_resp, &issuer.pk) {
        return serde_json::json!({"status": "error", "message": "credential finalization failed"});
    }

    let cred_e = user.cred.as_ref().unwrap().e;
    acc.add(cred_e);
    let acc_witness = acc.create_witness(cred_e);

    let (proof, _) = Prover::create_mandate(
        &user,
        scope.as_bytes(),
        intent_hash,
        k_index,
        committee.pk,
        &issuer.pk,
        acc_witness,
        acc.pk,
        acc.current_val,
    );

    let proof_bytes = encode_point(&proof);
    let nullifier_bytes = encode_point(&proof.nu);
    let slashing_tag_bytes = encode_point(&proof.f_tag);

    let mut c1c2_bytes = Vec::new();
    proof.c1.serialize_compressed(&mut c1c2_bytes).unwrap();
    proof.c2.serialize_compressed(&mut c1c2_bytes).unwrap();
    let audit_ciphertext = engine().encode(&c1c2_bytes);

    serde_json::json!({
        "status": "ok",
        "mandate_block": {
            "version": "0.1",
            "proof": proof_bytes,
            "nullifier": nullifier_bytes,
            "slashing_tag": slashing_tag_bytes,
            "audit_ciphertext": audit_ciphertext,
            "intent": req.get("intent").unwrap_or(&Value::Null),
            "scope": scope,
        }
    })
}

/// Proxy calls this to verify a mandate proof against the on-chain registry.
fn handle_verify_mandate(req: &Value) -> Value {
    use ark_ff::PrimeField;
    use sha2::{Digest, Sha256};
    use zkmandate_core::{MandateProof, Verifier};

    let registry_path = match req["registry"].as_str() {
        Some(p) => p,
        None => return serde_json::json!({"status": "error", "message": "registry path required"}),
    };
    let proof_b64 = match req["proof"].as_str() {
        Some(p) => p,
        None => return serde_json::json!({"status": "error", "message": "proof required"}),
    };
    let scope = req["scope"].as_str().unwrap_or("default");

    let registry_data: Value = match std::fs::read_to_string(registry_path) {
        Ok(s) => match serde_json::from_str(&s) {
            Ok(v) => v,
            Err(e) => return serde_json::json!({"status": "error", "message": format!("registry parse: {}", e)}),
        },
        Err(e) => return serde_json::json!({"status": "error", "message": format!("registry read: {}", e)}),
    };

    let proof_bytes = match engine().decode(proof_b64) {
        Ok(b) => b,
        Err(e) => return serde_json::json!({"status": "error", "message": format!("proof decode: {}", e)}),
    };
    let proof: MandateProof = match MandateProof::deserialize_compressed(&proof_bytes[..]) {
        Ok(p) => p,
        Err(e) => return serde_json::json!({"status": "error", "message": format!("proof deserialize: {}", e)}),
    };

    let issuer_w = decode_g2(registry_data["issuer"]["w"].as_str().unwrap_or(""));
    let issuer_h0 = decode_g1(registry_data["issuer"]["h0"].as_str().unwrap_or(""));
    let issuer_h_vec: Vec<G1> = registry_data["issuer"]["h_vec"].as_array()
        .map(|a| a.iter().filter_map(|v| v.as_str().map(decode_g1)).collect())
        .unwrap_or_default();
    let acc_pk = decode_g2(registry_data["accumulator"]["pk"].as_str().unwrap_or(""));
    let acc_val = decode_g1(registry_data["accumulator"]["val"].as_str().unwrap_or(""));
    let regulator_pk = decode_g1(registry_data["regulator"]["pk"].as_str().unwrap_or(""));

    let valid = Verifier::verify(
        &proof,
        scope.as_bytes(),
        regulator_pk,
        issuer_h_vec,
        issuer_h0,
        None,
        acc_pk,
        acc_val,
        issuer_w,
    );

    serde_json::json!({"status": "ok", "valid": valid})
}

/// One-shot end-to-end setup for the gateway-verified MCP benchmark.
///
/// In a single process (so the prover and the published accumulator value stay
/// consistent), this:
///   1. generates issuer / regulator-committee / accumulator using the public API,
///   2. issues ONE credential to a test user and adds it to the accumulator,
///   3. writes registry.json with the POST-add accumulator value (the "bulletin board"
///      the proxy loads to verify proofs), and
///   4. pre-generates `count` mandate blocks (varying the rate-limit index k so the
///      nullifiers do not collide) proven against that same accumulator value.
///
/// The proxy, loading the same registry.json, can therefore cryptographically verify
/// every emitted mandate. Uses only the public Accumulator API (no private fields).
fn handle_setup_e2e_batch(req: &Value) -> Value {
    use ark_ff::{UniformRand, PrimeField};
    use sha2::{Digest, Sha256};
    use std::time::Instant;
    use zkmandate_core::{Issuer, User, Prover, Accumulator, ThresholdCommittee};

    let mut rng = rand::thread_rng();

    let num_attrs = req["num_attrs"].as_u64().unwrap_or(20) as usize;
    let t = req["threshold_t"].as_u64().unwrap_or(2) as usize;
    let n = req["threshold_n"].as_u64().unwrap_or(3) as usize;
    let count = req["count"].as_u64().unwrap_or(50) as usize;
    let scope = req["scope"].as_str().unwrap_or("get_me");
    let registry_out = req["registry_out"].as_str().unwrap_or("registry.json");
    let mandates_out = req["mandates_out"].as_str().unwrap_or("mandates.json");

    // 1. System setup
    let issuer = Issuer::new(num_attrs);
    let committee = ThresholdCommittee::new(n, t);
    let mut acc = Accumulator::new();

    // 2. Issue one credential to a test user
    let demo_attrs: Vec<u64> = (0..num_attrs as u64).collect();
    let attrs: Vec<Scalar> = demo_attrs.iter().map(|i| Scalar::from(*i)).collect();
    let mut user = User::new(Scalar::rand(&mut rng), attrs);
    let issue_start = Instant::now();
    let issuance_req = user.prepare_issuance_request(&issuer.pk);
    let issuance_resp = match issuer.issue_blind_credential(issuance_req) {
        Some(r) => r,
        None => return serde_json::json!({"status": "error", "message": "issuance failed"}),
    };
    if !user.finalize_credential(issuance_resp, &issuer.pk) {
        return serde_json::json!({"status": "error", "message": "credential finalization failed"});
    }
    let cred_e = user.cred.as_ref().unwrap().e;
    acc.add(cred_e);
    let acc_witness = acc.create_witness(cred_e);
    let credential_issue_ms = issue_start.elapsed().as_secs_f64() * 1000.0;

    // 3. Publish registry.json with the POST-add accumulator value
    let registry = serde_json::json!({
        "issuer": {
            "w": encode_point(&issuer.pk.w),
            "h0": encode_point(&issuer.pk.h0),
            "h_vec": issuer.pk.h_vec.iter().map(|h| encode_point(h)).collect::<Vec<_>>(),
            "num_attrs": num_attrs,
        },
        "accumulator": {
            "pk": encode_point(&acc.pk),
            "val": encode_point(&acc.current_val),
        },
        "regulator": { "pk": encode_point(&committee.pk), "t": t, "n": n },
    });
    if let Err(e) = std::fs::write(registry_out, serde_json::to_string_pretty(&registry).unwrap()) {
        return serde_json::json!({"status": "error", "message": format!("registry write failed: {}", e)});
    }

    // 4. Pre-generate `count` mandate blocks against the same accumulator value
    let intent = serde_json::json!({"tool": scope});
    let intent_str = intent.to_string();
    let mut hasher = Sha256::new();
    hasher.update(intent_str.as_bytes());
    let intent_hash = Scalar::from_le_bytes_mod_order(&hasher.finalize());

    let mut blocks = Vec::with_capacity(count);
    let mut total_ns: u128 = 0;
    for i in 0..count {
        let k_index = (i as u64) + 1; // distinct rate-limit slot => distinct nullifier
        let t0 = Instant::now();
        let (proof, _) = Prover::create_mandate(
            &user,
            scope.as_bytes(),
            intent_hash,
            k_index,
            committee.pk,
            &issuer.pk,
            acc_witness.clone(),
            acc.pk,
            acc.current_val,
        );
        total_ns += t0.elapsed().as_nanos();

        let proof_b64 = encode_point(&proof);
        let nullifier_b64 = encode_point(&proof.nu);
        let slashing_tag_b64 = encode_point(&proof.f_tag);
        let mut c1c2_bytes = Vec::new();
        proof.c1.serialize_compressed(&mut c1c2_bytes).unwrap();
        proof.c2.serialize_compressed(&mut c1c2_bytes).unwrap();
        let audit_ciphertext = engine().encode(&c1c2_bytes);

        blocks.push(serde_json::json!({
            "version": "0.1",
            "proof": proof_b64,
            "nullifier": nullifier_b64,
            "slashing_tag": slashing_tag_b64,
            "audit_ciphertext": audit_ciphertext,
            "intent": intent.clone(),
            "scope": scope,
        }));
    }

    if let Err(e) = std::fs::write(mandates_out, serde_json::to_string(&blocks).unwrap()) {
        return serde_json::json!({"status": "error", "message": format!("mandates write failed: {}", e)});
    }

    let mean_gen_ms = if count > 0 { (total_ns as f64) / (count as f64) / 1_000_000.0 } else { 0.0 };
    let proof_size = blocks.first()
        .and_then(|b| b["proof"].as_str())
        .map(|s| engine().decode(s).map(|v| v.len()).unwrap_or(0))
        .unwrap_or(0);

    serde_json::json!({
        "status": "ok",
        "registry": registry_out,
        "mandates_path": mandates_out,
        "count": count,
        "num_attrs": num_attrs,
        "attribute_model": "demo scalar attributes",
        "attribute_values": demo_attrs,
        "credential_issued": true,
        "credential_issue_ms": credential_issue_ms,
        "accumulator_registered": true,
        "registry_contains_post_issue_accumulator": true,
        "threshold": format!("{}-of-{}", t, n),
        "scope": scope,
        "mean_gen_ms": mean_gen_ms,
        "proof_size_bytes": proof_size,
    })
}
