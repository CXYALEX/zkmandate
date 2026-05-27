use anyhow::{Result, anyhow};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::Instant;
use tokio::io::AsyncBufReadExt;
use tracing::{info, warn};
use std::io::stdout;

use ark_serialize::CanonicalDeserialize;
use zkmandate_core::{MandateProof, Verifier};

use crate::mandate;
use crate::nullifier_store::{NullifierStore, InsertResult};
use crate::VerifierParams;

pub struct BackendForwarder {
    backend_stdin: ChildStdin,
    backend_reader: BufReader<ChildStdout>,
    _child: Child,
}

impl BackendForwarder {
    pub fn spawn(cmd: &str) -> Result<Self> {
        let parts: Vec<&str> = cmd.split_whitespace().collect();
        if parts.is_empty() {
            return Err(anyhow!("empty backend command"));
        }

        let mut child = Command::new(parts[0])
            .args(&parts[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;

        let backend_stdin = child.stdin.take().ok_or_else(|| anyhow!("no stdin"))?;
        let backend_stdout = child.stdout.take().ok_or_else(|| anyhow!("no stdout"))?;

        Ok(Self {
            backend_stdin,
            backend_reader: BufReader::new(backend_stdout),
            _child: child,
        })
    }

    pub fn send(&mut self, msg: &str) -> Result<String> {
        writeln!(self.backend_stdin, "{}", msg)?;
        self.backend_stdin.flush()?;

        let mut line = String::new();
        self.backend_reader.read_line(&mut line)?;
        Ok(line)
    }

    pub fn send_notification(&mut self, msg: &str) -> Result<()> {
        writeln!(self.backend_stdin, "{}", msg)?;
        self.backend_stdin.flush()?;
        Ok(())
    }
}

/// Cryptographically verify a mandate proof against the published registry params.
/// Returns true iff the proof is valid for the given scope.
fn verify_proof(params: &VerifierParams, proof_bytes: &[u8], scope: &str) -> bool {
    let proof = match MandateProof::deserialize_compressed(proof_bytes) {
        Ok(p) => p,
        Err(_) => return false,
    };
    Verifier::verify(
        &proof,
        scope.as_bytes(),
        params.regulator_pk,
        params.h_vec.clone(),
        params.h0,
        None,
        params.acc_pk,
        params.acc_val,
        params.issuer_w,
    )
}

pub async fn run_proxy_loop(
    backend: &mut BackendForwarder,
    store: &NullifierStore,
    accept_unauthenticated: bool,
    verifier: Option<&VerifierParams>,
) -> Result<()> {
    let timing = std::env::var("ZKM_TIMING").is_ok();

    let stdin = tokio::io::stdin();
    let mut reader = tokio::io::BufReader::new(stdin);

    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 { break; }
        if line.trim().is_empty() { continue; }

        let mut request: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": {"code": -32700, "message": format!("Parse error: {}", e)},
                    "id": null
                });
                println!("{}", err_resp);
                stdout().flush()?;
                continue;
            }
        };

        let method = request["method"].as_str().unwrap_or("");
        if method != "tools/call" {
            if request.get("id").is_none() {
                backend.send_notification(&line)?;
            } else {
                let resp = backend.send(&line)?;
                print!("{}", resp);
                stdout().flush()?;
            }
            continue;
        }

        let t_parse_start = Instant::now();
        let mandate_block = mandate::extract_mandate(&request["params"])?;
        let parse_ms = t_parse_start.elapsed().as_secs_f64() * 1000.0;

        match mandate_block {
            None if accept_unauthenticated => {
                let resp = backend.send(&line)?;
                print!("{}", resp);
                stdout().flush()?;
            }
            None => {
                let err_resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": {"code": -32602, "message": "Missing zkmandate proof in _meta"},
                    "id": request["id"]
                });
                println!("{}", err_resp);
                stdout().flush()?;
            }
            Some(block) => {
                // Stage: ZK proof verification (against the registry bulletin board).
                let t_verify_start = Instant::now();
                let verify_ok = match verifier {
                    Some(params) => verify_proof(params, &block.proof, &block.scope),
                    None => true, // nullifier-only mode (no registry provided)
                };
                let verify_ms = t_verify_start.elapsed().as_secs_f64() * 1000.0;

                if !verify_ok {
                    warn!("Invalid mandate proof rejected for scope={}", block.scope);
                    let err_resp = serde_json::json!({
                        "jsonrpc": "2.0",
                        "error": {
                            "code": -32002,
                            "message": "Invalid mandate proof: ZK verification failed",
                            "data": {"scope": block.scope}
                        },
                        "id": request["id"]
                    });
                    println!("{}", err_resp);
                    stdout().flush()?;
                    continue;
                }

                // Stage: nullifier / replay-collision check.
                let intent_bytes = serde_json::to_vec(&block.intent)?;
                let t_null_start = Instant::now();
                let result = store.insert_or_detect_collision(
                    &block.scope,
                    &block.nullifier,
                    &block.slashing_tag,
                    &intent_bytes,
                )?;
                let nullifier_ms = t_null_start.elapsed().as_secs_f64() * 1000.0;

                match result {
                    InsertResult::Inserted => {
                        info!("Mandate accepted for scope={}", block.scope);
                        if let Some(params) = request.get_mut("params") {
                            mandate::strip_mandate(params);
                        }
                        let cleaned = serde_json::to_string(&request)?;
                        let t_backend_start = Instant::now();
                        let resp = backend.send(&cleaned)?;
                        let backend_ms = t_backend_start.elapsed().as_secs_f64() * 1000.0;

                        if timing {
                            eprintln!(
                                "ZKM_TIMING parse={:.4} verify={:.4} nullifier={:.4} backend={:.4}",
                                parse_ms, verify_ms, nullifier_ms, backend_ms
                            );
                        }

                        print!("{}", resp);
                        stdout().flush()?;
                    }
                    InsertResult::CollisionDetected { other_intent_hash: _, other_slashing_tag: _ } => {
                        warn!(
                            "CRLN collision detected! scope={}, triggering slashing",
                            block.scope
                        );
                        let err_resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "error": {
                                "code": -32001,
                                "message": "Rate limit exceeded: nullifier collision detected",
                                "data": {
                                    "scope": block.scope,
                                    "slashing_triggered": true,
                                }
                            },
                            "id": request["id"]
                        });
                        println!("{}", err_resp);
                        stdout().flush()?;
                    }
                }
            }
        }
    }

    Ok(())
}
