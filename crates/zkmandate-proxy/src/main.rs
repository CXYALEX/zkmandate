mod forwarder;
mod nullifier_store;
use anyhow::{anyhow, Result};
use clap::Parser;
use zkmandate_core::protocol::{PublicParameters, ServerPolicy};

#[derive(Parser, Debug)]
#[command(name = "zkmandate-proxy")]
struct Args {
    #[arg(long)]
    backend_cmd: String,
    #[arg(long, default_value = "stdio")]
    backend_mode: String,
    #[arg(long, default_value = "nullifiers.db")]
    db_path: String,
    #[arg(long)]
    registry: String,
    #[arg(long)]
    policy_file: Option<String>,
}
pub fn load_registry(
    path: &str,
    policy_path: Option<&str>,
) -> Result<(PublicParameters, ServerPolicy)> {
    let data: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    let params = PublicParameters::from_registry(&data)?;
    let policy = match policy_path {
        Some(path) => serde_json::from_str(&std::fs::read_to_string(path)?)?,
        None => serde_json::from_value(data["policy"].clone())?,
    };
    Ok((params, policy))
}
#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();
    let args = Args::parse();
    if args.backend_mode != "stdio" {
        return Err(anyhow!("only stdio backend mode is supported"));
    }
    let (params, policy) = load_registry(&args.registry, args.policy_file.as_deref())?;
    let store = nullifier_store::NullifierStore::new(&args.db_path)?;
    let mut backend = forwarder::BackendForwarder::spawn(&args.backend_cmd)?;
    forwarder::run_proxy_loop(
        &mut backend,
        &store,
        &args.registry,
        args.policy_file.as_deref(),
        &params,
        &policy,
    )
    .await
}
