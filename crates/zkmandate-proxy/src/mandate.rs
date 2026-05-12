use anyhow::{Result, anyhow};
use serde_json::Value;

pub struct MandateBlock {
    pub version: String,
    pub proof: Vec<u8>,
    pub nullifier: Vec<u8>,
    pub slashing_tag: Vec<u8>,
    pub audit_ciphertext: Vec<u8>,
    pub intent: Value,
    pub scope: String,
}

pub fn extract_mandate(request: &Value) -> Result<Option<MandateBlock>> {
    let meta = match request.get("_meta") {
        Some(m) => m,
        None => return Ok(None),
    };

    let zkm = match meta.get("zkmandate") {
        Some(z) => z,
        None => return Ok(None),
    };

    let engine = base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    let version = zkm["version"].as_str().unwrap_or("0.1").to_string();
    let proof = engine.decode(zkm["proof"].as_str().ok_or_else(|| anyhow!("missing proof"))?)?;
    let nullifier = engine.decode(zkm["nullifier"].as_str().ok_or_else(|| anyhow!("missing nullifier"))?)?;
    let slashing_tag = engine.decode(zkm["slashing_tag"].as_str().unwrap_or(""))?;
    let audit_ciphertext = engine.decode(zkm["audit_ciphertext"].as_str().unwrap_or(""))?;
    let intent = zkm["intent"].clone();
    let scope = zkm["scope"].as_str().unwrap_or("default").to_string();

    Ok(Some(MandateBlock {
        version,
        proof,
        nullifier,
        slashing_tag,
        audit_ciphertext,
        intent,
        scope,
    }))
}

pub fn strip_mandate(request: &mut Value) {
    if let Some(meta) = request.get_mut("_meta") {
        if let Some(obj) = meta.as_object_mut() {
            obj.remove("zkmandate");
        }
    }
}
