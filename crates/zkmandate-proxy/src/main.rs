mod mandate;
mod nullifier_store;
mod forwarder;

use clap::Parser;
use anyhow::{Result, anyhow};
use tracing::{info, warn};

use ark_bls12_381::{G1Projective as G1, G2Projective as G2};
use ark_serialize::CanonicalDeserialize;
use base64::Engine;
use serde_json::Value;

/// Public parameters published on the "bulletin board" (registry.json), used by the
/// gateway to cryptographically verify each mandate proof before forwarding.
#[derive(Clone)]
pub struct VerifierParams {
    pub regulator_pk: G1,
    pub h_vec: Vec<G1>,
    pub h0: G1,
    pub acc_pk: G2,
    pub acc_val: G1,
    pub issuer_w: G2,
}

fn b64() -> base64::engine::general_purpose::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

fn decode_g1(s: &str) -> Result<G1> {
    let bytes = b64().decode(s).map_err(|e| anyhow!("g1 b64: {}", e))?;
    G1::deserialize_compressed(&bytes[..]).map_err(|e| anyhow!("g1 decode: {}", e))
}

fn decode_g2(s: &str) -> Result<G2> {
    let bytes = b64().decode(s).map_err(|e| anyhow!("g2 b64: {}", e))?;
    G2::deserialize_compressed(&bytes[..]).map_err(|e| anyhow!("g2 decode: {}", e))
}

/// Load the public verification parameters from the on-chain-style registry file.
fn load_verifier_params(path: &str) -> Result<VerifierParams> {
    let data: Value = serde_json::from_str(&std::fs::read_to_string(path)?)?;

    let issuer_w = decode_g2(data["issuer"]["w"].as_str().ok_or_else(|| anyhow!("missing issuer.w"))?)?;
    let h0 = decode_g1(data["issuer"]["h0"].as_str().ok_or_else(|| anyhow!("missing issuer.h0"))?)?;
    let h_vec: Vec<G1> = data["issuer"]["h_vec"]
        .as_array()
        .ok_or_else(|| anyhow!("missing issuer.h_vec"))?
        .iter()
        .filter_map(|v| v.as_str().and_then(|s| decode_g1(s).ok()))
        .collect();
    let acc_pk = decode_g2(data["accumulator"]["pk"].as_str().ok_or_else(|| anyhow!("missing accumulator.pk"))?)?;
    let acc_val = decode_g1(data["accumulator"]["val"].as_str().ok_or_else(|| anyhow!("missing accumulator.val"))?)?;
    let regulator_pk = decode_g1(data["regulator"]["pk"].as_str().ok_or_else(|| anyhow!("missing regulator.pk"))?)?;

    Ok(VerifierParams { regulator_pk, h_vec, h0, acc_pk, acc_val, issuer_w })
}

#[derive(Parser, Debug)]
#[command(name = "zkmandate-proxy", about = "MCP authorization proxy with zk-mandate verification")]
struct Args {
    #[arg(long)]
    backend_cmd: String,

    #[arg(long, default_value = "stdio")]
    backend_mode: String,

    #[arg(long, default_value = "nullifiers.db")]
    db_path: String,

    #[arg(long)]
    policy_file: Option<String>,

    #[arg(long)]
    issuer_pk: Option<String>,

    #[arg(long)]
    regulator_pk: Option<String>,

    /// Path to the registry.json bulletin board. When provided, the gateway
    /// cryptographically verifies each mandate proof before forwarding.
    #[arg(long)]
    registry: Option<String>,

    #[arg(long, default_value = "false")]
    accept_unauthenticated: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let args = Args::parse();

    info!("Starting zkmandate-proxy");
    info!("Backend command: {}", args.backend_cmd);
    info!("Backend mode: {}", args.backend_mode);
    info!("DB path: {}", args.db_path);

    let verifier_params = match &args.registry {
        Some(path) => match load_verifier_params(path) {
            Ok(p) => {
                info!("Loaded verifier params from registry: {}", path);
                Some(p)
            }
            Err(e) => return Err(anyhow!("failed to load registry {}: {}", path, e)),
        },
        None => {
            warn!("No --registry provided: gateway will NOT verify ZK proofs (nullifier-only mode)");
            None
        }
    };

    let store = nullifier_store::NullifierStore::new(&args.db_path)?;
    info!("Nullifier store initialized");

    let mut backend = forwarder::BackendForwarder::spawn(&args.backend_cmd)?;
    info!("Backend spawned");

    forwarder::run_proxy_loop(
        &mut backend,
        &store,
        args.accept_unauthenticated,
        verifier_params.as_ref(),
    )
    .await?;

    Ok(())
}
