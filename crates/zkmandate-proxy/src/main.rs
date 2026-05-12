mod mandate;
mod nullifier_store;
mod forwarder;

use clap::Parser;
use anyhow::Result;
use tracing::info;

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

    #[arg(long, default_value = "false")]
    accept_unauthenticated: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();

    info!("Starting zkmandate-proxy");
    info!("Backend command: {}", args.backend_cmd);
    info!("Backend mode: {}", args.backend_mode);
    info!("DB path: {}", args.db_path);

    let store = nullifier_store::NullifierStore::new(&args.db_path)?;
    info!("Nullifier store initialized");

    let mut backend = forwarder::BackendForwarder::spawn(&args.backend_cmd)?;
    info!("Backend spawned");

    forwarder::run_proxy_loop(&mut backend, &store, args.accept_unauthenticated).await?;

    Ok(())
}
