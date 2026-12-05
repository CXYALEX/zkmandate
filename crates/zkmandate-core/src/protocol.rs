//! Request encoding, intent checks, and ephemeral-agent signatures.
//! JSON objects are sorted recursively; floating-point numbers are disallowed.
use crate::{
    compressed, decode_exact, Disclosure, Error, IssuerPK, MandateContext, MandateProof, Verifier,
};
use ark_bls12_381::{G1Projective as G1, G2Projective as G2};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const VERSION: &str = "0.3-no-range";
pub fn canonical_json(value: &Value) -> Result<Vec<u8>, Error> {
    fn sorted(v: &Value) -> Result<Value, Error> {
        Ok(match v {
            Value::Object(o) => {
                let mut keys: Vec<_> = o.keys().collect();
                keys.sort();
                let mut out = serde_json::Map::new();
                for k in keys {
                    out.insert(k.clone(), sorted(&o[k])?);
                }
                Value::Object(out)
            }
            Value::Array(xs) => Value::Array(xs.iter().map(sorted).collect::<Result<_, _>>()?),
            Value::Number(n) if !n.is_i64() && !n.is_u64() => return Err(Error::Encoding),
            _ => v.clone(),
        })
    }
    serde_json::to_vec(&sorted(value)?).map_err(|_| Error::Encoding)
}
pub fn intent_digest(intent: &Value) -> Result<[u8; 32], Error> {
    Ok(Sha256::digest(canonical_json(intent)?).into())
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireDisclosure {
    pub index: u32,
    pub value: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MandateBlock {
    pub version: String,
    pub proof: String,
    pub nullifier: String,
    pub slashing_tag: String,
    pub audit_ciphertext: String,
    pub intent: Value,
    pub scope: String,
    pub agent_pk: String,
    pub agent_signature: String,
    pub disclosed: Vec<WireDisclosure>,
}
pub fn b64<T: ark_serialize::CanonicalSerialize>(v: &T) -> String {
    B64.encode(compressed(v))
}
pub fn from_b64<T: ark_serialize::CanonicalDeserialize>(s: &str) -> Result<T, Error> {
    decode_exact(&B64.decode(s).map_err(|_| Error::Encoding)?)
}
impl MandateBlock {
    pub fn context(&self) -> Result<MandateContext, Error> {
        let agent_pk: [u8; 32] = B64
            .decode(&self.agent_pk)
            .map_err(|_| Error::Encoding)?
            .try_into()
            .map_err(|_| Error::Encoding)?;
        let disclosed = self
            .disclosed
            .iter()
            .map(|d| {
                Ok(Disclosure {
                    index: d.index,
                    value: from_b64(&d.value)?,
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(MandateContext {
            scope: self.scope.as_bytes().to_vec(),
            intent_hash: intent_digest(&self.intent)?,
            agent_pk,
            disclosed,
        })
    }
    fn signature_message(&self, action: &Value) -> Result<Vec<u8>, Error> {
        // Sign every authorization field and the entire tool-call action. No transport id is included.
        canonical_json(
            &json!({"domain":"ZKMANDATE_AGENT_V3","action":action,"intent":self.intent,
            "proof":self.proof,"scope":self.scope,"agent_pk":self.agent_pk,"disclosed":self.disclosed,
            "version":self.version,"nullifier":self.nullifier,"slashing_tag":self.slashing_tag,"audit_ciphertext":self.audit_ciphertext}),
        )
    }
    pub fn new(proof: &MandateProof, context: &MandateContext, intent: Value) -> Self {
        Self {
            version: VERSION.into(),
            proof: b64(proof),
            nullifier: b64(&proof.nu),
            slashing_tag: b64(&proof.f_tag),
            audit_ciphertext: B64.encode([compressed(&proof.c1), compressed(&proof.c2)].concat()),
            intent,
            scope: String::from_utf8(context.scope.clone()).expect("UTF-8 request scope"),
            agent_pk: B64.encode(context.agent_pk),
            agent_signature: String::new(),
            disclosed: context
                .disclosed
                .iter()
                .map(|d| WireDisclosure {
                    index: d.index,
                    value: b64(&d.value),
                })
                .collect(),
        }
    }
    pub fn sign(&mut self, action: &Value, key: &SigningKey) -> Result<(), Error> {
        if B64.encode(key.verifying_key().to_bytes()) != self.agent_pk {
            return Err(Error::InvalidInput);
        }
        self.agent_signature = B64.encode(key.sign(&self.signature_message(action)?).to_bytes());
        Ok(())
    }
    pub fn verify_signature(&self, action: &Value) -> Result<(), Error> {
        let ctx = self.context()?;
        let pk = VerifyingKey::from_bytes(&ctx.agent_pk).map_err(|_| Error::Encoding)?;
        let sig = Signature::from_slice(
            &B64.decode(&self.agent_signature)
                .map_err(|_| Error::Encoding)?,
        )
        .map_err(|_| Error::Encoding)?;
        pk.verify_strict(&self.signature_message(action)?, &sig)
            .map_err(|_| Error::Authorization("agent signature"))
    }
    pub fn verify(
        &self,
        action: &Value,
        params: &PublicParameters,
        policy: &ServerPolicy,
    ) -> Result<VerifiedMandate, Error> {
        if self.version != VERSION {
            return Err(Error::Authorization("proof version"));
        }
        let context = self.context()?;
        self.verify_signature(action)?;
        policy.check(&self.scope, &self.intent, action, &context.disclosed)?;
        let proof: MandateProof = from_b64(&self.proof)?;
        if self.nullifier != b64(&proof.nu)
            || self.slashing_tag != b64(&proof.f_tag)
            || self.audit_ciphertext
                != B64.encode([compressed(&proof.c1), compressed(&proof.c2)].concat())
        {
            return Err(Error::Authorization("proof metadata"));
        }
        if !Verifier::verify(
            &proof,
            &context,
            params.regulator_pk,
            params.issuer.h_vec.clone(),
            params.issuer.h0,
            None,
            params.acc_pk,
            params.acc_val,
            params.issuer.w,
        ) {
            return Err(Error::Authorization("mandate proof"));
        }
        Ok(VerifiedMandate {
            scope: self.scope.clone(),
            nullifier: compressed(&proof.nu),
            tag: compressed(&proof.f_tag),
            challenge: compressed(&context.tag_challenge()),
            proof,
            context,
        })
    }
}
#[derive(Clone)]
pub struct PublicParameters {
    pub issuer: IssuerPK,
    pub regulator_pk: G1,
    pub acc_pk: G2,
    pub acc_val: G1,
}
impl PublicParameters {
    pub fn from_registry(reg: &Value) -> Result<Self, Error> {
        fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str, Error> {
            v[k].as_str().ok_or(Error::Encoding)
        }
        let h_vec = reg["issuer"]["h_vec"]
            .as_array()
            .ok_or(Error::Encoding)?
            .iter()
            .map(|v| from_b64(v.as_str().ok_or(Error::Encoding)?))
            .collect::<Result<_, Error>>()?;
        Ok(Self {
            issuer: IssuerPK {
                w: from_b64(text(&reg["issuer"], "w")?)?,
                h0: from_b64(text(&reg["issuer"], "h0")?)?,
                h_vec,
            },
            regulator_pk: from_b64(text(&reg["regulator"], "pk")?)?,
            acc_pk: from_b64(text(&reg["accumulator"], "pk")?)?,
            acc_val: from_b64(text(&reg["accumulator"], "val")?)?,
        })
    }
    pub fn registry(&self) -> Value {
        json!({"version":VERSION,"issuer":{"w":b64(&self.issuer.w),"h0":b64(&self.issuer.h0),"h_vec":self.issuer.h_vec.iter().map(b64).collect::<Vec<_>>()},
            "accumulator":{"pk":b64(&self.acc_pk),"val":b64(&self.acc_val)},"regulator":{"pk":b64(&self.regulator_pk)}})
    }
}
pub struct VerifiedMandate {
    pub scope: String,
    pub nullifier: Vec<u8>,
    pub tag: Vec<u8>,
    pub challenge: Vec<u8>,
    pub proof: MandateProof,
    pub context: MandateContext,
}

/// A server selects its active scope and accepted credential attributes independently of the caller.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerPolicy {
    pub scope: String,
    pub tools: Vec<String>,
    #[serde(default)]
    pub required_attributes: Vec<WireDisclosure>,
}
impl ServerPolicy {
    pub fn check(
        &self,
        scope: &str,
        intent: &Value,
        action: &Value,
        disclosed: &[Disclosure],
    ) -> Result<(), Error> {
        if scope != self.scope || self.tools.is_empty() {
            return Err(Error::Authorization("scope"));
        }
        let tool = action["name"].as_str().ok_or(Error::Encoding)?;
        if !self.tools.iter().any(|t| t == tool) {
            return Err(Error::Authorization("tool"));
        }
        match_intent(intent, action)?;
        for required in &self.required_attributes {
            let value = from_b64(&required.value)?;
            if !disclosed
                .iter()
                .any(|d| d.index == required.index && d.value == value)
            {
                return Err(Error::Authorization("credential policy"));
            }
        }
        Ok(())
    }
}
/// Intent schema: tool (required); optional exact arguments, and optional constraints.
/// Constraints support equals/integer maximum/path_prefix, and reject unknown operators.
pub fn match_intent(intent: &Value, action: &Value) -> Result<(), Error> {
    let obj = intent.as_object().ok_or(Error::Encoding)?;
    if obj
        .keys()
        .any(|k| !matches!(k.as_str(), "tool" | "arguments" | "constraints"))
    {
        return Err(Error::Authorization("unknown intent field"));
    }
    if intent["tool"].as_str().is_none()
        || intent["tool"] != action["name"]
        || !action["arguments"].is_object()
    {
        return Err(Error::Authorization("intent tool"));
    }
    if let Some(exact) = obj.get("arguments") {
        if !exact.is_object() || canonical_json(exact)? != canonical_json(&action["arguments"])? {
            return Err(Error::Authorization("intent arguments"));
        }
    }
    if let Some(constraints) = obj.get("constraints") {
        for (field, rule) in constraints.as_object().ok_or(Error::Encoding)? {
            let actual = action["arguments"]
                .get(field)
                .ok_or(Error::Authorization("missing constrained argument"))?;
            let rule = rule.as_object().ok_or(Error::Encoding)?;
            if rule.is_empty() {
                return Err(Error::Authorization("empty constraint"));
            }
            for (op, bound) in rule {
                let valid = match op.as_str() {
                    "equals" => canonical_json(actual)? == canonical_json(bound)?,
                    "maximum" => match (actual.as_i64(), bound.as_i64()) {
                        (Some(a), Some(b)) => a <= b,
                        _ => false,
                    },
                    "path_prefix" => match (actual.as_str(), bound.as_str()) {
                        (Some(a), Some(b)) => safe_path_prefix(a, b),
                        _ => false,
                    },
                    _ => false,
                };
                if !valid {
                    return Err(Error::Authorization("intent constraint"));
                }
            }
        }
    }
    Ok(())
}
fn safe_path_prefix(path: &str, prefix: &str) -> bool {
    // The backend must resolve paths under the same trusted namespace; symlink confinement is a backend responsibility.
    if !path.starts_with('/')
        || !prefix.starts_with('/')
        || path.contains('\\')
        || prefix.contains('\\')
        || path.contains('\0')
        || prefix.contains('\0')
    {
        return false;
    }
    let bad = |s: &str| s.split('/').any(|c| c == ".." || c == ".");
    if bad(path) || bad(prefix) {
        return false;
    }
    let pre = prefix.trim_end_matches('/');
    path == pre || path.starts_with(&(pre.to_owned() + "/"))
}
pub fn action_from_params(params: &Value) -> Result<Value, Error> {
    let obj = params.as_object().ok_or(Error::Encoding)?;
    if obj
        .keys()
        .any(|k| !matches!(k.as_str(), "name" | "arguments" | "_meta"))
    {
        return Err(Error::Authorization("unknown tool-call field"));
    }
    if params["name"].as_str().is_none() || !params["arguments"].is_object() {
        return Err(Error::Encoding);
    }
    // Only zkmandate is interpreted in _meta. Other metadata is stripped before forwarding.
    Ok(json!({"name":params["name"],"arguments":params["arguments"]}))
}
pub fn new_agent_key() -> SigningKey {
    SigningKey::generate(&mut rand::rngs::OsRng)
}

/// Synthetic context for microbenchmarks; production uses canonical Intent and the real agent key.
pub fn bench_context(scope: &[u8], intent: ark_bls12_381::Fr) -> MandateContext {
    let key = SigningKey::from_bytes(&[42u8; 32]);
    MandateContext::new(
        scope,
        Sha256::digest(compressed(&intent)).into(),
        key.verifying_key().to_bytes(),
    )
}

/// Agent-side seed decoding. Wallet mandate creation takes only the public key.
pub fn agent_from_seed(seed: &str) -> Result<SigningKey, Error> {
    let bytes: [u8; 32] = B64
        .decode(seed)
        .map_err(|_| Error::Encoding)?
        .try_into()
        .map_err(|_| Error::Encoding)?;
    Ok(SigningKey::from_bytes(&bytes))
}
pub fn encode_agent_bytes(bytes: &[u8]) -> String {
    B64.encode(bytes)
}
pub fn decode_agent_public(encoded: &str) -> Result<[u8; 32], Error> {
    let bytes: [u8; 32] = B64
        .decode(encoded)
        .map_err(|_| Error::Encoding)?
        .try_into()
        .map_err(|_| Error::Encoding)?;
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| Error::Encoding)?;
    if key.is_weak() {
        return Err(Error::Encoding);
    }
    Ok(bytes)
}
