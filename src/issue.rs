//! Building a licence (SPEC.md section 6.3).

use std::path::Path;

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::request::{self, Request};
use crate::{Refusal, b64, signer};

fn canonical(value: &Value) -> Vec<u8> {
    serde_json_canonicalizer::to_vec(value).expect("a JSON value always serialises")
}

fn entitlements(request: &Request) -> Value {
    Value::Array(
        request
            .ent
            .iter()
            .map(|e| {
                let mut m = Map::new();
                m.insert("name".into(), json!(e.name));
                if let Some((nbf, exp)) = e.window {
                    m.insert("nbf".into(), json!(nbf));
                    m.insert("exp".into(), json!(exp));
                }
                Value::Object(m)
            })
            .collect(),
    )
}

/// The licence ID: base64url of the SHA-256 of the canonical normalised request.
pub fn licence_id(request: &Request) -> String {
    let normalised = json!({
        "dev": request.dev,
        "nbf": request.nbf,
        "exp": request.exp,
        "ent": entitlements(request),
    });
    b64::encode(&Sha256::digest(canonical(&normalised)))
}

/// Checks the request bytes and has the signer sign the licence for them.
pub fn issue(request_bytes: &[u8], signer_cmd: &Path) -> Result<String, Refusal> {
    let request = request::check(request_bytes)?;
    let payload = json!({
        "v": 1,
        "lid": licence_id(&request),
        "dev": request.dev,
        "nbf": request.nbf,
        "exp": request.exp,
        "ent": entitlements(&request),
    });
    let kid = signer::key_id(signer_cmd)?;
    let header = json!({"alg": "Ed25519", "kid": kid, "typ": "licence+jws"});
    let signing_input = format!(
        "{}.{}",
        b64::encode(&canonical(&header)),
        b64::encode(&canonical(&payload))
    );
    let signature = signer::sign(signer_cmd, &kid, signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{signature}"))
}
