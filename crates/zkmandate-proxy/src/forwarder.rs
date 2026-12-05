use crate::nullifier_store::{InsertResult, NullifierStore};
use anyhow::{anyhow, Result};
use serde_json::{json, Value};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};
use tokio::io::AsyncBufReadExt;
use zkmandate_core::protocol::{
    action_from_params, b64, MandateBlock, PublicParameters, ServerPolicy,
};
use zkmandate_core::{compressed, decode_exact, SlashingVerifier};

pub struct BackendForwarder {
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    child: Child,
}
impl Drop for BackendForwarder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
impl BackendForwarder {
    pub fn spawn(cmd: &str) -> Result<Self> {
        let parts: Vec<&str> = cmd.split_whitespace().collect();
        let (first, args) = parts
            .split_first()
            .ok_or_else(|| anyhow!("empty backend command"))?;
        let mut child = Command::new(first)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let stdin = child.stdin.take().ok_or_else(|| anyhow!("backend stdin"))?;
        let stdout = BufReader::new(
            child
                .stdout
                .take()
                .ok_or_else(|| anyhow!("backend stdout"))?,
        );
        Ok(Self {
            stdin,
            stdout,
            child,
        })
    }
    fn send(&mut self, msg: &Value) -> Result<Option<String>> {
        writeln!(self.stdin, "{}", msg)?;
        self.stdin.flush()?;
        if msg.get("id").is_none() {
            return Ok(None);
        }
        let mut line = String::new();
        if self.stdout.read_line(&mut line)? == 0 {
            return Err(anyhow!("backend closed connection"));
        }
        Ok(Some(line))
    }
}
fn output(v: &Value) -> Result<()> {
    println!("{}", v);
    std::io::stdout().flush()?;
    Ok(())
}
fn failure(id: &Value, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":-32001,"message":message}})
}
#[allow(clippy::too_many_arguments)]
pub async fn run_proxy_loop(
    backend: &mut BackendForwarder,
    store: &NullifierStore,
    registry: &str,
    policy_path: Option<&str>,
    pinned: &PublicParameters,
    initial_policy: &ServerPolicy,
) -> Result<()> {
    let mut input = tokio::io::BufReader::new(tokio::io::stdin());
    let mut line = String::new();
    loop {
        line.clear();
        if input.read_line(&mut line).await? == 0 {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        let mut req: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => {
                output(&failure(&Value::Null, "invalid JSON-RPC request"))?;
                continue;
            }
        };
        let has_id = req.get("id").is_some();
        let id = req.get("id").cloned().unwrap_or(Value::Null);
        let method = req["method"].as_str().unwrap_or("");
        if method != "tools/call" {
            // MCP session setup and discovery have no application Action; reject unclassified methods.
            if !matches!(
                method,
                "initialize"
                    | "ping"
                    | "tools/list"
                    | "notifications/initialized"
                    | "notifications/cancelled"
            ) {
                if has_id {
                    output(&failure(&id, "unsupported MCP method"))?;
                }
                continue;
            }
            if let Some(resp) = backend.send(&req)? {
                print!("{}", resp);
                std::io::stdout().flush()?;
            }
            continue;
        }
        let parse_start = std::time::Instant::now();
        let decision = (|| -> Result<(Value, InsertResult, [f64; 3])> {
            let action = action_from_params(&req["params"])?;
            let block: MandateBlock =
                serde_json::from_value(req["params"]["_meta"]["zkmandate"].clone())?;
            let parse_ms = parse_start.elapsed().as_secs_f64() * 1000.;
            let verify_start = std::time::Instant::now();
            // Reload revocation digest and active scope at request time; pin long-term setup keys.
            let (params, policy) = crate::load_registry(registry, policy_path)?;
            if compressed(&params.issuer) != compressed(&pinned.issuer)
                || params.acc_pk != pinned.acc_pk
                || params.regulator_pk != pinned.regulator_pk
            {
                return Err(anyhow!(
                    "setup keys changed; restart proxy with the trusted registry"
                ));
            }
            if policy.tools != initial_policy.tools
                || serde_json::to_vec(&policy.required_attributes)?
                    != serde_json::to_vec(&initial_policy.required_attributes)?
            {
                return Err(anyhow!("authorization policy changed; restart proxy"));
            }
            let verified = block.verify(&action, &params, &policy)?;
            let verify_ms = verify_start.elapsed().as_secs_f64() * 1000.;
            let store_start = std::time::Instant::now();
            let result = store.insert_or_detect_collision(
                &verified.scope,
                &verified.nullifier,
                &verified.tag,
                &verified.challenge,
            )?;
            Ok((
                action,
                result,
                [
                    parse_ms,
                    verify_ms,
                    store_start.elapsed().as_secs_f64() * 1000.,
                ],
            ))
        })();
        match decision {
            Err(e) => {
                if has_id {
                    output(&failure(&id, &e.to_string()))?;
                }
            }
            Ok((action, InsertResult::Inserted, timing)) => {
                req["params"] = action;
                let backend_start = std::time::Instant::now();
                if let Some(resp) = backend.send(&req)? {
                    print!("{}", resp);
                    std::io::stdout().flush()?;
                }
                if std::env::var_os("ZKM_TIMING").is_some() {
                    eprintln!(
                        "ZKM_TIMING parse={:.6} verify={:.6} nullifier={:.6} backend={:.6}",
                        timing[0],
                        timing[1],
                        timing[2],
                        backend_start.elapsed().as_secs_f64() * 1000.
                    );
                }
            }
            Ok((_, InsertResult::Duplicate, _)) => {
                if has_id {
                    output(&failure(&id, "nullifier already consumed (same challenge)"))?;
                }
            }
            Ok((
                _,
                InsertResult::CollisionDetected {
                    other_challenge,
                    other_tag,
                },
                _,
            )) => {
                let block: MandateBlock =
                    serde_json::from_value(req["params"]["_meta"]["zkmandate"].clone())?;
                let ctx = block.context()?;
                let old_f = decode_exact(&other_tag)?;
                let old_c = decode_exact(&other_challenge)?;
                let proof: zkmandate_core::MandateProof =
                    zkmandate_core::protocol::from_b64(&block.proof)?;
                let pk = SlashingVerifier::recover_identity(
                    old_f,
                    old_c,
                    proof.f_tag,
                    ctx.tag_challenge(),
                );
                if has_id {
                    let mut response =
                        failure(&id, "nullifier already consumed (different challenge)");
                    response["error"]["data"] =
                        json!({"identity_recovered":pk.is_some(),"user_pk":pk.as_ref().map(b64)});
                    output(&response)?;
                }
            }
        }
    }
    Ok(())
}
