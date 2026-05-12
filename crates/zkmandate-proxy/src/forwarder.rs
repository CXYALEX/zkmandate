use anyhow::{Result, anyhow};
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use tracing::{info, warn};

use crate::mandate;
use crate::nullifier_store::{NullifierStore, InsertResult};

pub struct BackendForwarder {
    child: Child,
}

impl BackendForwarder {
    pub fn spawn(cmd: &str) -> Result<Self> {
        let parts: Vec<&str> = cmd.split_whitespace().collect();
        if parts.is_empty() {
            return Err(anyhow!("empty backend command"));
        }

        let child = Command::new(parts[0])
            .args(&parts[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;

        Ok(Self { child })
    }

    pub fn send(&mut self, msg: &str) -> Result<String> {
        let stdin = self.child.stdin.as_mut().ok_or_else(|| anyhow!("no stdin"))?;
        writeln!(stdin, "{}", msg)?;
        stdin.flush()?;

        let stdout = self.child.stdout.as_mut().ok_or_else(|| anyhow!("no stdout"))?;
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line)?;
        Ok(line)
    }
}

pub async fn run_proxy_loop(
    backend: &mut BackendForwarder,
    store: &NullifierStore,
    accept_unauthenticated: bool,
) -> Result<()> {
    let stdin = std::io::stdin();
    let reader = BufReader::new(stdin.lock());

    for line in reader.lines() {
        let line = line?;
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
                continue;
            }
        };

        let method = request["method"].as_str().unwrap_or("");
        if method != "tools/call" {
            let resp = backend.send(&line)?;
            print!("{}", resp);
            continue;
        }

        let mandate_block = mandate::extract_mandate(&request["params"])?;

        match mandate_block {
            None if accept_unauthenticated => {
                let resp = backend.send(&line)?;
                print!("{}", resp);
            }
            None => {
                let err_resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": {"code": -32602, "message": "Missing zkmandate proof in _meta"},
                    "id": request["id"]
                });
                println!("{}", err_resp);
            }
            Some(block) => {
                let intent_bytes = serde_json::to_vec(&block.intent)?;
                let result = store.insert_or_detect_collision(
                    &block.scope,
                    &block.nullifier,
                    &block.slashing_tag,
                    &intent_bytes,
                )?;

                match result {
                    InsertResult::Inserted => {
                        info!("Mandate accepted for scope={}", block.scope);
                        if let Some(params) = request.get_mut("params") {
                            mandate::strip_mandate(params);
                        }
                        let cleaned = serde_json::to_string(&request)?;
                        let resp = backend.send(&cleaned)?;
                        print!("{}", resp);
                    }
                    InsertResult::CollisionDetected { other_intent_hash, other_slashing_tag } => {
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
                    }
                }
            }
        }
    }

    Ok(())
}
