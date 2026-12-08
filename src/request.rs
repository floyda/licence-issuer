//! The issuing request and the checks 1 to 7 of SPEC.md section 6.2.

use crate::Refusal;
use crate::json::{self, Value};

pub const MAX_REQUEST_BYTES: usize = 65536;
pub const MAX_TIME: u64 = 9_007_199_254_740_991;
pub const MAX_WINDOW: u64 = 31_622_400;
pub const MAX_ENTITLEMENTS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entitlement {
    pub name: String,
    pub window: Option<(u64, u64)>,
}

/// A request that has passed every check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub dev: String,
    pub nbf: u64,
    pub exp: u64,
    /// Sorted by name, as bytes.
    pub ent: Vec<Entitlement>,
}

fn malformed(what: &str) -> Refusal {
    Refusal::new("MALFORMED_REQUEST", what)
}

/// A string for `dev`, an entitlement name or a key ID: 1 to 64 characters from `A-Z a-z 0-9 . _ -`.
pub fn is_identifier(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn take_string(v: &Value, what: &str) -> Result<String, Refusal> {
    match v {
        Value::Str(s) => Ok(s.clone()),
        _ => Err(malformed(&format!("{what} must be a string"))),
    }
}

fn take_time(v: &Value, what: &str) -> Result<u64, Refusal> {
    match v {
        Value::Int(n) => Ok(*n),
        _ => Err(malformed(&format!("{what} must be a plain integer"))),
    }
}

/// Members of an object that must be exactly `required` plus any of `optional`.
fn members<'a>(
    v: &'a Value,
    what: &str,
    required: &[&str],
    optional: &[&str],
) -> Result<Vec<(&'a str, &'a Value)>, Refusal> {
    let Value::Object(list) = v else {
        return Err(malformed(&format!("{what} must be an object")));
    };
    for (name, _) in list {
        if !required.contains(&name.as_str()) && !optional.contains(&name.as_str()) {
            return Err(malformed(&format!("{what} has an unknown member {name:?}")));
        }
    }
    for name in required {
        if !list.iter().any(|(n, _)| n == name) {
            return Err(malformed(&format!("{what} lacks the member {name:?}")));
        }
    }
    Ok(list.iter().map(|(n, v)| (n.as_str(), v)).collect())
}

fn get<'a>(list: &[(&str, &'a Value)], name: &str) -> Option<&'a Value> {
    list.iter().find(|(n, _)| *n == name).map(|(_, v)| *v)
}

/// Runs checks 1 to 7 on the bytes of a request.
pub fn check(bytes: &[u8]) -> Result<Request, Refusal> {
    // Check 1: shape.
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(malformed("the request is over 65536 bytes"));
    }
    let doc = json::parse(bytes).map_err(|e| malformed(&format!("not strict JSON: {e}")))?;
    let top = members(&doc, "the request", &["dev", "nbf", "exp", "ent"], &[])?;
    let dev = take_string(get(&top, "dev").unwrap(), "dev")?;
    let nbf = take_time(get(&top, "nbf").unwrap(), "nbf")?;
    let exp = take_time(get(&top, "exp").unwrap(), "exp")?;
    let Value::Array(items) = get(&top, "ent").unwrap() else {
        return Err(malformed("ent must be an array"));
    };
    let mut ent = Vec::with_capacity(items.len());
    for item in items {
        let m = members(item, "an entitlement", &["name"], &["nbf", "exp"])?;
        let name = take_string(get(&m, "name").unwrap(), "name")?;
        let e_nbf = get(&m, "nbf").map(|v| take_time(v, "nbf")).transpose()?;
        let e_exp = get(&m, "exp").map(|v| take_time(v, "exp")).transpose()?;
        ent.push((name, e_nbf, e_exp));
    }

    // Check 2: value rules.
    let bad = |what: &str| Refusal::new("BAD_VALUE", what);
    if !is_identifier(&dev) {
        return Err(bad("dev is not 1 to 64 characters from A-Z a-z 0-9 . _ -"));
    }
    for (name, _, _) in &ent {
        if !is_identifier(name) {
            return Err(bad(
                "an entitlement name is not 1 to 64 characters from A-Z a-z 0-9 . _ -",
            ));
        }
    }
    let times = [nbf, exp]
        .into_iter()
        .chain(ent.iter().flat_map(|(_, a, b)| [*a, *b]).flatten());
    for t in times {
        if t > MAX_TIME {
            return Err(bad("a time is over 9007199254740991"));
        }
    }

    // Check 3: windows.
    let bad_window = |what: &str| Refusal::new("BAD_WINDOW", what);
    if exp <= nbf {
        return Err(bad_window("exp is not greater than nbf"));
    }
    let mut entitlements = Vec::with_capacity(ent.len());
    for (name, e_nbf, e_exp) in ent {
        let window = match (e_nbf, e_exp) {
            (None, None) => None,
            (Some(a), Some(b)) if b > a => Some((a, b)),
            (Some(_), Some(_)) => {
                return Err(bad_window("an entitlement exp is not greater than its nbf"));
            }
            _ => {
                return Err(bad_window("an entitlement has only one of nbf and exp"));
            }
        };
        entitlements.push(Entitlement { name, window });
    }

    // Check 4: length of the licence window.
    if exp - nbf > MAX_WINDOW {
        return Err(Refusal::new(
            "WINDOW_TOO_LONG",
            "the licence window is longer than 31622400 seconds",
        ));
    }

    // Check 5: number of entitlements.
    if entitlements.len() > MAX_ENTITLEMENTS {
        return Err(Refusal::new(
            "TOO_MANY_ENTITLEMENTS",
            "more than 64 entitlements",
        ));
    }

    // Check 6: unique names.
    entitlements.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    if let Some(pair) = entitlements.windows(2).find(|p| p[0].name == p[1].name) {
        return Err(Refusal::new(
            "DUPLICATE_ENTITLEMENT",
            format!("the entitlement {:?} appears twice", pair[0].name),
        ));
    }

    // Check 7: entitlement windows inside the licence window.
    for e in &entitlements {
        if let Some((a, b)) = e.window
            && (a < nbf || b > exp)
        {
            return Err(Refusal::new(
                "ENTITLEMENT_OUTSIDE_LICENCE",
                format!("the window of {:?} lies outside the licence window", e.name),
            ));
        }
    }

    Ok(Request {
        dev,
        nbf,
        exp,
        ent: entitlements,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(text: &str) -> &'static str {
        check(text.as_bytes()).expect_err("refused").code
    }

    #[test]
    fn order_of_checks() {
        assert_eq!(code("[]"), "MALFORMED_REQUEST");
        assert_eq!(
            code(r#"{"dev":"d","nbf":-1,"exp":2,"ent":[]}"#),
            "MALFORMED_REQUEST"
        );
        assert_eq!(
            code(r#"{"dev":"d!","nbf":5,"exp":2,"ent":[]}"#),
            "BAD_VALUE"
        );
        assert_eq!(
            code(r#"{"dev":"d","nbf":0,"exp":99999999999999999999999,"ent":[]}"#),
            "BAD_VALUE"
        );
        assert_eq!(
            code(r#"{"dev":"d","nbf":5,"exp":5,"ent":[]}"#),
            "BAD_WINDOW"
        );
        assert_eq!(
            code(r#"{"dev":"d","nbf":0,"exp":31622401,"ent":[]}"#),
            "WINDOW_TOO_LONG"
        );
        assert!(check(br#"{"dev":"d","nbf":0,"exp":31622400,"ent":[]}"#).is_ok());
        assert_eq!(
            code(r#"{"dev":"d","nbf":0,"exp":9,"ent":[{"name":"a","nbf":1}]}"#),
            "BAD_WINDOW"
        );
        assert_eq!(
            code(r#"{"dev":"d","nbf":0,"exp":9,"ent":[{"name":"a"},{"name":"a"}]}"#),
            "DUPLICATE_ENTITLEMENT"
        );
        assert_eq!(
            code(r#"{"dev":"d","nbf":2,"exp":9,"ent":[{"name":"a","nbf":1,"exp":3}]}"#),
            "ENTITLEMENT_OUTSIDE_LICENCE"
        );
        assert!(
            check(br#"{"dev":"d","nbf":2,"exp":9,"ent":[{"name":"a","nbf":2,"exp":9}]}"#).is_ok()
        );
    }

    #[test]
    fn too_many() {
        let ents: Vec<String> = (0..65).map(|i| format!(r#"{{"name":"n{i}"}}"#)).collect();
        let text = format!(
            r#"{{"dev":"d","nbf":0,"exp":9,"ent":[{}]}}"#,
            ents.join(",")
        );
        assert_eq!(code(&text), "TOO_MANY_ENTITLEMENTS");
    }
}
