use anyhow::{anyhow, bail, Result};
use ark_bls12_381::Fr as Scalar;
use ark_ff::UniformRand;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use serde_json::{json, Value};
use std::{
    io::{self, Read},
    path::Path,
};
use zkmandate_core::protocol::{self, b64, from_b64, MandateBlock, PublicParameters, ServerPolicy};
use zkmandate_core::{
    compressed, Accumulator, Issuer, IssuerPK, MandateContext, NonMembershipWitness, Prover,
    ThresholdCommittee, User,
};

#[derive(CanonicalSerialize, CanonicalDeserialize)]
struct WalletState {
    user: User,
    issuer: IssuerPK,
    witness: NonMembershipWitness,
}
fn read_json(path: &str) -> Result<Value> {
    Ok(serde_json::from_str(&std::fs::read_to_string(path)?)?)
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().ok_or_else(|| anyhow!("missing {}", k))
}
fn required<T: CanonicalDeserialize>(v: &Value, k: &str) -> Result<T> {
    Ok(from_b64(text(v, k)?)?)
}
fn attributes(v: &Value) -> Result<Vec<Scalar>> {
    v.as_array()
        .ok_or_else(|| anyhow!("attributes must be an array of unsigned integers"))?
        .iter()
        .map(|m| {
            Ok(Scalar::from(
                m.as_u64().ok_or_else(|| anyhow!("invalid attribute"))?,
            ))
        })
        .collect()
}
fn write_new(path: &str, value: &Value, private: bool) -> Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    let mut f = options.open(path)?;
    f.write_all(&serde_json::to_vec_pretty(value)?)?;
    Ok(())
}
fn replace_private(path: &str, value: &Value) -> Result<()> {
    // The local admin CLI is single-writer. Deployments serialize issuer/accumulator state updates.
    let temp = format!("{}.{}.tmp", path, std::process::id());
    write_new(&temp, value, true)?;
    std::fs::rename(&temp, path)?;
    Ok(())
}
fn setup(req: &Value) -> Result<Value> {
    let output = text(req, "output")?;
    let secret_path = req["private_output"]
        .as_str()
        .map(String::from)
        .unwrap_or_else(|| format!("{}.issuer-private.json", output));
    if Path::new(output).exists() || Path::new(&secret_path).exists() {
        bail!("setup output already exists");
    }
    let count = req["num_attrs"].as_u64().unwrap_or(5) as usize;
    let t = req["threshold_t"].as_u64().unwrap_or(2) as usize;
    let n = req["threshold_n"].as_u64().unwrap_or(3) as usize;
    if count > 1024 || t == 0 || t > n || n > 100 {
        bail!("invalid setup dimensions");
    }
    let issuer = Issuer::new(count);
    let acc = Accumulator::new();
    let committee = ThresholdCommittee::new(n, t);
    let params = PublicParameters {
        issuer: issuer.pk.clone(),
        acc_pk: acc.pk,
        acc_val: acc.current_val,
        regulator_pk: committee.pk,
    };
    let mut registry = params.registry();
    let policy: ServerPolicy = serde_json::from_value(req["policy"].clone())?;
    registry["policy"] = serde_json::to_value(policy)?;
    registry["regulator"]["public_shares"] =
        json!(committee.public_shares.iter().map(b64).collect::<Vec<_>>());
    registry["regulator"]["t"] = json!(t);
    registry["regulator"]["n"] = json!(n);
    let secret =
        json!({"issuer_sk":b64(&issuer.sk),"accumulator":b64(&acc),"records":[],"registry":output});
    write_new(&secret_path, &secret, true)?;
    // The local setup fixture distributes one private file per committee member.
    let mut share_paths = Vec::new();
    for (i, share) in committee.shares.iter().enumerate() {
        let path = format!("{}.regulator-{}.private.json", output, i + 1);
        write_new(
            &path,
            &json!({"index":i,"share":b64(share),"pk":b64(&committee.pk),"public_shares":committee.public_shares.iter().map(b64).collect::<Vec<_>>(),"t":t,"n":n}),
            true,
        )?;
        share_paths.push(path);
    }
    write_new(output, &registry, false)?;
    Ok(
        json!({"status":"ok","registry_path":output,"issuer_private_path":secret_path,"regulator_share_paths":share_paths}),
    )
}
fn prepare_issuance(req: &Value) -> Result<Value> {
    let params = PublicParameters::from_registry(&read_json(text(req, "registry")?)?)?;
    let attrs = attributes(&req["attributes"])?;
    if attrs.len() + 1 != params.issuer.h_vec.len() {
        bail!("attribute count does not match issuer");
    }
    let sk = req["user_sk"]
        .as_str()
        .map(from_b64)
        .transpose()?
        .unwrap_or_else(|| Scalar::rand(&mut rand::thread_rng()));
    if sk == Scalar::from(0u64) {
        bail!("user secret must be nonzero");
    }
    let mut user = User::new(sk, attrs);
    let request = user.prepare_issuance_request(&params.issuer);
    Ok(
        json!({"status":"ok","user_state":b64(&user),"issuance_request":b64(&request),"user_pk":b64(&user.pk)}),
    )
}
/// Administrative issuer operation. The caller supplies attributes already checked at enrollment.
fn issue(req: &Value) -> Result<Value> {
    let path = text(req, "issuer_private")?;
    let mut state = read_json(path)?;
    let reg = read_json(text(&state, "registry")?)?;
    let params = PublicParameters::from_registry(&reg)?;
    let issuer = Issuer::from_keys(required(&state, "issuer_sk")?, params.issuer.clone())?;
    let request = required(req, "issuance_request")?;
    let verified = attributes(&req["verified_attributes"])?;
    let pk = required(req, "verified_user_pk")?;
    let response = issuer
        .issue_blind_credential(request, &verified, pk)
        .ok_or_else(|| anyhow!("issuance proof or verified attributes do not match"))?;
    let mut acc: Accumulator = required(&state, "accumulator")?;
    if acc.pk != params.acc_pk || acc.current_val != params.acc_val {
        bail!("issuer accumulator and registry disagree");
    }
    let witness = acc
        .create_non_membership_witness(response.e)
        .ok_or_else(|| anyhow!("witness issuance failed"))?;
    state["accumulator"] = json!(b64(&acc));
    state["records"]
        .as_array_mut()
        .ok_or_else(|| anyhow!("invalid issuer records"))?
        .push(json!({"pk":b64(&pk),"e":b64(&response.e)}));
    replace_private(path, &state)?;
    Ok(json!({"status":"ok","issuance_response":b64(&response),"witness":b64(&witness)}))
}
fn finalize(req: &Value) -> Result<Value> {
    let params = PublicParameters::from_registry(&read_json(text(req, "registry")?)?)?;
    let mut user: User = required(req, "user_state")?;
    if !user.finalize_credential(required(req, "issuance_response")?, &params.issuer) {
        bail!("credential finalization failed");
    }
    let witness: NonMembershipWitness = required(req, "witness")?;
    if !Accumulator::verify_non_membership(
        params.acc_val,
        params.acc_pk,
        &witness,
        user.cred.as_ref().unwrap().e,
    ) {
        bail!("invalid non-membership witness");
    }
    Ok(
        json!({"status":"ok","wallet_state":b64(&WalletState { user,issuer:params.issuer,witness })}),
    )
}
fn create_mandate(req: &Value) -> Result<Value> {
    let params = PublicParameters::from_registry(&read_json(text(req, "registry")?)?)?;
    let mut wallet: WalletState = required(req, "wallet_state")?;
    if compressed(&wallet.issuer) != compressed(&params.issuer) {
        bail!("wallet credential belongs to a different issuer");
    }
    if let Some(wit) = req["witness"].as_str() {
        wallet.witness = from_b64(wit)?;
    }
    let scope = text(req, "scope")?;
    let intent = req["intent"].clone();
    let action = req["action"].clone();
    let agent_pk = protocol::decode_agent_public(text(req, "agent_pk")?)?;
    let mut context = MandateContext::new(
        scope.as_bytes(),
        protocol::intent_digest(&intent)?,
        agent_pk,
    );
    if let Some(disclosed) = req["disclosed"].as_array() {
        for idx in disclosed {
            let index =
                idx.as_u64()
                    .ok_or_else(|| anyhow!("invalid disclosure index"))? as usize;
            let value = *wallet
                .user
                .attributes
                .get(index)
                .ok_or_else(|| anyhow!("disclosure index out of bounds"))?;
            context.disclosed.push(zkmandate_core::Disclosure {
                index: index as u32,
                value,
            });
        }
        context.disclosed.sort_by_key(|d| d.index);
    }
    let reg = read_json(text(req, "registry")?)?;
    let policy: ServerPolicy = serde_json::from_value(reg["policy"].clone())?;
    policy.check(scope, &intent, &action, &context.disclosed)?;
    let proof_start = std::time::Instant::now();
    let proof = Prover::try_create_mandate(
        &wallet.user,
        &context,
        req["k_index"]
            .as_u64()
            .ok_or_else(|| anyhow!("missing k_index"))?,
        params.regulator_pk,
        &params.issuer,
        Some(wallet.witness),
        params.acc_pk,
        params.acc_val,
    )?;
    let proof_gen_ms = proof_start.elapsed().as_secs_f64() * 1000.;
    let block = MandateBlock::new(&proof, &context, intent);
    Ok(
        json!({"status":"ok","mandate_block":block,"proof_size_bytes":compressed(&proof).len(),"proof_gen_ms":proof_gen_ms}),
    )
}
// Convenience composition for the demo/benchmark. The separate commands preserve the Agent/Wallet boundary.
fn full_mandate(req: &Value) -> Result<Value> {
    let key = protocol::new_agent_key();
    let mut wallet_request = req.clone();
    wallet_request["agent_pk"] = json!(protocol::encode_agent_bytes(
        &key.verifying_key().to_bytes()
    ));
    let mut result = create_mandate(&wallet_request)?;
    let mut block: MandateBlock = serde_json::from_value(result["mandate_block"].clone())?;
    block.sign(&req["action"], &key)?;
    result["mandate_block"] = serde_json::to_value(block)?;
    Ok(result)
}
fn sign_request(req: &Value) -> Result<Value> {
    let key = protocol::agent_from_seed(text(req, "agent_seed")?)?;
    let mut block: MandateBlock = serde_json::from_value(req["mandate_block"].clone())?;
    block.sign(&req["action"], &key)?;
    Ok(json!({"status":"ok","mandate_block":block}))
}
fn revoke(req: &Value) -> Result<Value> {
    let path = text(req, "issuer_private")?;
    let mut state = read_json(path)?;
    let reg_path = text(&state, "registry")?.to_owned();
    let mut reg = read_json(&reg_path)?;
    let pk = text(req, "user_pk")?;
    let records = state["records"]
        .as_array()
        .ok_or_else(|| anyhow!("invalid records"))?;
    let ids = records
        .iter()
        .filter(|r| r["pk"].as_str() == Some(pk))
        .map(|r| required(r, "e"))
        .collect::<Result<Vec<Scalar>>>()?;
    if ids.is_empty() {
        bail!("identity has no issued credentials");
    }
    let mut acc: Accumulator = required(&state, "accumulator")?;
    let mut updates = Vec::new();
    for id in ids {
        let before = acc.current_val;
        if acc.add(id) {
            updates.push(json!({"identifier":b64(&id),"previous_value":b64(&before)}));
        }
    }
    reg["accumulator"]["val"] = json!(b64(&acc.current_val));
    state["accumulator"] = json!(b64(&acc));
    replace_private(path, &state)?;
    let temp = format!("{}.{}.tmp", reg_path, std::process::id());
    write_new(&temp, &reg, false)?;
    std::fs::rename(temp, &reg_path)?;
    Ok(json!({"status":"ok","revocation_updates":updates}))
}
fn refresh(req: &Value) -> Result<Value> {
    let mut state: WalletState = required(req, "wallet_state")?;
    let id = state
        .user
        .cred
        .as_ref()
        .ok_or_else(|| anyhow!("missing credential"))?
        .e;
    for update in req["revocation_updates"]
        .as_array()
        .ok_or_else(|| anyhow!("updates required"))?
    {
        if !state.witness.update_on_addition(
            id,
            required(update, "identifier")?,
            required(update, "previous_value")?,
        ) {
            bail!("credential revoked");
        }
    }
    let params = PublicParameters::from_registry(&read_json(text(req, "registry")?)?)?;
    if !Accumulator::verify_non_membership(params.acc_val, params.acc_pk, &state.witness, id) {
        bail!("incomplete or invalid refresh");
    }
    Ok(json!({"status":"ok","wallet_state":b64(&state)}))
}
fn setup_batch(req: &Value) -> Result<Value> {
    let registry_out = req["registry_out"].as_str().unwrap_or("registry.json");
    let blocks_out = req["mandates_out"].as_str().unwrap_or("mandates.json");
    let scope = req["scope"].as_str().unwrap_or("get_me");
    let count = req["count"].as_u64().unwrap_or(5);
    let num = req["num_attrs"].as_u64().unwrap_or(20);
    let tool = req["action"]["name"].as_str().unwrap_or(scope);
    let action = if req["action"].is_object() {
        req["action"].clone()
    } else {
        json!({"name":tool,"arguments":{}})
    };
    let intent = if req["intent"].is_object() {
        req["intent"].clone()
    } else {
        json!({"tool":tool,"arguments":action["arguments"]})
    };
    let policy = req
        .get("policy")
        .cloned()
        .unwrap_or_else(|| json!({"scope":scope,"tools":[tool],"required_attributes":[]}));
    let start = std::time::Instant::now();
    let setup = setup(
        &json!({"output":registry_out,"num_attrs":num,"policy":policy,"threshold_t":req["threshold_t"].as_u64().unwrap_or(2),"threshold_n":req["threshold_n"].as_u64().unwrap_or(3)}),
    )?;
    let attrs: Vec<u64> = (0..num).collect();
    let prepared = prepare_issuance(&json!({"registry":registry_out,"attributes":attrs}))?;
    let issued = issue(
        &json!({"issuer_private":setup["issuer_private_path"],"issuance_request":prepared["issuance_request"],"verified_attributes":attrs,"verified_user_pk":prepared["user_pk"]}),
    )?;
    let finalized = finalize(
        &json!({"registry":registry_out,"user_state":prepared["user_state"],"issuance_response":issued["issuance_response"],"witness":issued["witness"]}),
    )?;
    let issue_ms = start.elapsed().as_secs_f64() * 1000.;
    let mut blocks = Vec::new();
    let begin = std::time::Instant::now();
    let mut size = 0;
    let mut proof_ms = 0.;
    for k in 1..=count {
        let result = full_mandate(
            &json!({"registry":registry_out,"wallet_state":finalized["wallet_state"],"scope":scope,"intent":intent,"action":action,"k_index":k,"disclosed":req.get("disclosed").cloned().unwrap_or(json!([]))}),
        )?;
        proof_ms += result["proof_gen_ms"].as_f64().unwrap();
        size = result["proof_size_bytes"].as_u64().unwrap();
        blocks.push(result["mandate_block"].clone());
    }
    let elapsed = begin.elapsed().as_secs_f64() * 1000.;
    write_new(blocks_out, &json!(blocks), true)?;
    let wallet_out = format!("{}.wallet-private.json", blocks_out);
    write_new(&wallet_out, &finalized, true)?;
    Ok(
        json!({"status":"ok","registry":registry_out,"mandates_path":blocks_out,"wallet_state_path":wallet_out,"issuer_private_path":setup["issuer_private_path"],"user_pk":prepared["user_pk"],"count":count,"proof_size_bytes":size,"mean_gen_ms":proof_ms/(count.max(1) as f64),"mean_block_gen_ms":elapsed/(count.max(1) as f64),"num_attrs":num,"attribute_values":attrs,"attribute_model":"issuer-verified demo scalar attributes","threshold":format!("{}-of-{}",req["threshold_t"].as_u64().unwrap_or(2),req["threshold_n"].as_u64().unwrap_or(3)),"setup_and_enrollment_ms":issue_ms,"version":protocol::VERSION,"range_proof":false}),
    )
}
fn committee_public(reg: &Value) -> Result<ThresholdCommittee> {
    let r = &reg["regulator"];
    let n = r["n"]
        .as_u64()
        .ok_or_else(|| anyhow!("missing regulator count"))? as usize;
    let t = r["t"]
        .as_u64()
        .ok_or_else(|| anyhow!("missing regulator threshold"))? as usize;
    if t == 0 || t > n || n > 100 {
        bail!("invalid committee");
    }
    let public_shares = r["public_shares"]
        .as_array()
        .ok_or_else(|| anyhow!("missing public shares"))?
        .iter()
        .map(|v| {
            Ok(from_b64(
                v.as_str().ok_or_else(|| anyhow!("invalid share"))?,
            )?)
        })
        .collect::<Result<Vec<_>>>()?;
    if public_shares.len() != n {
        bail!("invalid public shares");
    }
    Ok(ThresholdCommittee {
        shares: vec![Scalar::from(0u64); n],
        pk: required(r, "pk")?,
        public_shares,
        t,
        n,
    })
}
fn decrypt_share(req: &Value) -> Result<Value> {
    let reg = read_json(text(req, "registry")?)?;
    let private = read_json(text(req, "share_file")?)?;
    let mut committee = committee_public(&reg)?;
    let index = private["index"]
        .as_u64()
        .ok_or_else(|| anyhow!("missing share index"))? as usize;
    if index >= committee.n {
        bail!("share index out of bounds");
    }
    let secret: Scalar = required(&private, "share")?;
    if zkmandate_core::identity_base() * secret != committee.public_shares[index] {
        bail!("share does not match committee");
    }
    committee.shares[index] = secret;
    let share = committee.decrypt_share_proven(index, required(req, "c1")?)?;
    Ok(json!({"status":"ok","decryption_share":b64(&share)}))
}
fn recover(req: &Value) -> Result<Value> {
    let committee = committee_public(&read_json(text(req, "registry")?)?)?;
    let shares = req["decryption_shares"]
        .as_array()
        .ok_or_else(|| anyhow!("shares required"))?
        .iter()
        .map(|v| {
            Ok(from_b64(
                v.as_str().ok_or_else(|| anyhow!("invalid share"))?,
            )?)
        })
        .collect::<Result<Vec<_>>>()?;
    let pk = committee.recover_verified(required(req, "c1")?, required(req, "c2")?, &shares)?;
    Ok(json!({"status":"ok","user_pk":b64(&pk)}))
}
fn handle(req: &Value) -> Result<Value> {
    match text(req, "command")? {
        "setup" | "setup_registry" => setup(req),
        "prepare_issuance" => prepare_issuance(req),
        "issue_credential" => issue(req),
        "finalize_credential" => finalize(req),
        "full_mandate" => full_mandate(req),
        "create_mandate" => create_mandate(req),
        "sign_request" => sign_request(req),
        "agent_keygen" => {
            let key = protocol::new_agent_key();
            Ok(
                json!({"status":"ok","agent_seed":protocol::encode_agent_bytes(&key.to_bytes()),"agent_pk":protocol::encode_agent_bytes(&key.verifying_key().to_bytes())}),
            )
        }
        "revoke_user" => revoke(req),
        "refresh_witness" => refresh(req),
        "setup_e2e_batch" => setup_batch(req),
        "decrypt_share" => decrypt_share(req),
        "recover_identity" => recover(req),
        "user_keygen" => {
            let user = User::new(Scalar::rand(&mut rand::thread_rng()), vec![]);
            Ok(json!({"status":"ok","user_sk":b64(&user.sk),"user_pk":b64(&user.pk)}))
        }
        "issuer_keygen" => {
            let issuer = Issuer::new(req["num_attrs"].as_u64().unwrap_or(20) as usize);
            Ok(json!({"status":"ok","issuer_sk":b64(&issuer.sk),"issuer_pk":b64(&issuer.pk)}))
        }
        "verify_mandate" => {
            let reg = read_json(text(req, "registry")?)?;
            let params = PublicParameters::from_registry(&reg)?;
            let policy: ServerPolicy = serde_json::from_value(reg["policy"].clone())?;
            let block: MandateBlock = serde_json::from_value(req["mandate_block"].clone())?;
            Ok(json!({"status":"ok","valid":block.verify(&req["action"],&params,&policy).is_ok()}))
        }
        _ => bail!("unknown command"),
    }
}
fn main() -> Result<()> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let result = serde_json::from_str(&input)
        .map_err(anyhow::Error::from)
        .and_then(|v| handle(&v));
    let output = match result {
        Ok(v) => v,
        Err(e) => json!({"status":"error","message":e.to_string()}),
    };
    println!("{}", output);
    Ok(())
}
