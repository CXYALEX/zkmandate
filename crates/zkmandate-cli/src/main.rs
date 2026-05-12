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
        "credential_issue" => handle_credential_issue(&request),
        "mandate_generate" => handle_mandate_generate(&request),
        "access_verify" => handle_access_verify(&request),
        "crln_trace" => handle_crln_trace(&request),
        "threshold_audit" => handle_threshold_audit(&request),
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

fn handle_credential_issue(_req: &Value) -> Value {
    serde_json::json!({"status": "ok", "message": "credential_issue: use full setup flow"})
}

fn handle_mandate_generate(_req: &Value) -> Value {
    serde_json::json!({"status": "ok", "message": "mandate_generate: use full setup flow"})
}

fn handle_access_verify(_req: &Value) -> Value {
    serde_json::json!({"status": "ok", "message": "access_verify: use full setup flow"})
}

fn handle_crln_trace(_req: &Value) -> Value {
    serde_json::json!({"status": "ok", "message": "crln_trace: use full setup flow"})
}

fn handle_threshold_audit(_req: &Value) -> Value {
    serde_json::json!({"status": "ok", "message": "threshold_audit: use full setup flow"})
}
