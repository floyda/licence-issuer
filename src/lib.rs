//! The licence issuer: checks an issuing request (SPEC.md section 6) and has the signer sign a licence.

pub mod b64;
pub mod issue;
pub mod json;
pub mod request;
pub mod signer;

/// A refusal: one reason code from SPEC.md section 7 and a message.
#[derive(Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: &'static str,
    pub message: String,
}

impl Refusal {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Refusal {
            code,
            message: message.into(),
        }
    }

    /// The refusal as the one line of JSON that section 8.1 prints, newline included.
    pub fn to_line(&self) -> String {
        let value = serde_json::json!({"code": self.code, "message": self.message});
        format!("{value}\n")
    }
}
