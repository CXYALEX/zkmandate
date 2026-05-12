use anyhow::Result;
use serde_json::Value;
use std::io::{self, Read};
use ark_serialize::CanonicalSerialize;
use base64::Engine;

fn engine() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

fn encode_point<T: CanonicalSerialize>(item: &T) -> String {
    let mut bytes = Vec::new();
    item.serialize_compressed(&mut bytes).unwrap();
    engine().encode(&bytes)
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
        "full_mandate" => handle_full_mandate(&request),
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

fn handle_full_mandate(req: &Value) -> Value {
    use ark_bls12_381::Fr as Scalar;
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

    let issuer = Issuer::new(num_attrs);
    let committee = ThresholdCommittee::new(3, 2);
    let mut acc = Accumulator::new();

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
