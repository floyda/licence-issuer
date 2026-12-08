//! End-to-end tests of `licence-issue` with shell-script signers.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

const APPENDIX_REQUEST: &str = r#"{"dev":"device-0001","nbf":1767225600,"exp":1769904000,"ent":[{"name":"export-pdf"},{"name":"beta-sync","nbf":1767225600,"exp":1767830400}]}"#;
const APPENDIX_SIGNATURE: &str =
    "IailDh78OE1XqlMLTA7FCqvQ-aknsV1_3TJMlqWYp9f2NCb7R00If3GjXtaE8aIepPO8hxQxZoDMWHqXq0DNBQ";
const APPENDIX_LICENCE: &str = "eyJhbGciOiJFZDI1NTE5Iiwia2lkIjoicmZjODAzMi10ZXN0MSIsInR5cCI6ImxpY2VuY2UrandzIn0.eyJkZXYiOiJkZXZpY2UtMDAwMSIsImVudCI6W3siZXhwIjoxNzY3ODMwNDAwLCJuYW1lIjoiYmV0YS1zeW5jIiwibmJmIjoxNzY3MjI1NjAwfSx7Im5hbWUiOiJleHBvcnQtcGRmIn1dLCJleHAiOjE3Njk5MDQwMDAsImxpZCI6IjM1bWdiWjVHZmJPdmNfSmJGVW5kcFdEbWx3Q3BvaDF4bFdwOU1vZENtdDAiLCJuYmYiOjE3NjcyMjU2MDAsInYiOjF9.IailDh78OE1XqlMLTA7FCqvQ-aknsV1_3TJMlqWYp9f2NCb7R00If3GjXtaE8aIepPO8hxQxZoDMWHqXq0DNBQ";

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn scratch() -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("licence-issue-test-{}-{n}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// A signer that has key `kid`, signs with `sig`, and records the signing input in `<dir>/input`.
fn good_signer(dir: &Path, kid: &str, sig: &str) -> PathBuf {
    let body = format!(
        r#"case "$1" in
key-id) echo {kid} ;;
sign) [ "$2" = {kid} ] || exit 1; cat > "{d}/input"; echo {sig}; echo "$2" > "{d}/sign-kid" ;;
esac"#,
        d = dir.display()
    );
    script(dir, "signer", &body)
}

fn run(dir: &Path, request: &[u8], signer: &Path) -> Output {
    let req = dir.join("request.json");
    fs::write(&req, request).unwrap();
    Command::new(env!("CARGO_BIN_EXE_licence-issue"))
        .arg("--request")
        .arg(&req)
        .arg("--signer-cmd")
        .arg(signer)
        .output()
        .unwrap()
}

fn refusal_code(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let text = String::from_utf8(out.stdout.clone()).unwrap();
    assert!(text.ends_with('\n') && text.matches('\n').count() == 1);
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert!(v["message"].is_string());
    v["code"].as_str().unwrap().to_string()
}

#[test]
fn appendix_a_byte_for_byte() {
    let dir = scratch();
    let signer = good_signer(&dir, "rfc8032-test1", APPENDIX_SIGNATURE);
    let out = run(&dir, APPENDIX_REQUEST.as_bytes(), &signer);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8(out.stdout).unwrap(), APPENDIX_LICENCE);
    // The signer was asked to sign exactly the signing input, with the header's key ID.
    let input = fs::read_to_string(dir.join("input")).unwrap();
    assert_eq!(input, APPENDIX_LICENCE.rsplit_once('.').unwrap().0);
    assert_eq!(
        fs::read_to_string(dir.join("sign-kid")).unwrap(),
        "rfc8032-test1\n"
    );
}

#[test]
fn entitlement_order_does_not_matter() {
    let dir = scratch();
    let signer = good_signer(&dir, "k", APPENDIX_SIGNATURE);
    let swapped = r#"{"ent":[{"nbf":1767225600,"name":"beta-sync","exp":1767830400},{"name":"export-pdf"}],"exp":1769904000,"nbf":1767225600,"dev":"device-0001"}"#;
    let a = run(&dir, APPENDIX_REQUEST.as_bytes(), &signer);
    let b = run(&dir, swapped.as_bytes(), &signer);
    assert_eq!(a.stdout, b.stdout);
    assert_eq!(a.status.code(), Some(0));
}

#[test]
fn refusals_do_not_call_the_signer() {
    let dir = scratch();
    let marker = dir.join("called");
    let signer = script(&dir, "spy", &format!("touch {}; exit 1", marker.display()));
    let cases = [
        ("", "MALFORMED_REQUEST"),
        (
            r#"{"dev":"d","nbf":1.0,"exp":2,"ent":[]}"#,
            "MALFORMED_REQUEST",
        ),
        (
            r#"{"dev":"d","nbf":1,"exp":2,"ent":[],"x":1}"#,
            "MALFORMED_REQUEST",
        ),
        (r#"{"dev":"","nbf":1,"exp":2,"ent":[]}"#, "BAD_VALUE"),
        (
            r#"{"dev":"d","nbf":1,"exp":9007199254740992,"ent":[]}"#,
            "BAD_VALUE",
        ),
        (r#"{"dev":"d","nbf":2,"exp":2,"ent":[]}"#, "BAD_WINDOW"),
        (
            r#"{"dev":"d","nbf":0,"exp":31622401,"ent":[]}"#,
            "WINDOW_TOO_LONG",
        ),
        (
            r#"{"dev":"d","nbf":0,"exp":9,"ent":[{"name":"a"},{"name":"a"}]}"#,
            "DUPLICATE_ENTITLEMENT",
        ),
        (
            r#"{"dev":"d","nbf":5,"exp":9,"ent":[{"name":"a","nbf":4,"exp":9}]}"#,
            "ENTITLEMENT_OUTSIDE_LICENCE",
        ),
        (
            r#"{"dev":"d","nbf":5,"exp":9,"ent":[{"name":"a","nbf":5,"exp":10}]}"#,
            "ENTITLEMENT_OUTSIDE_LICENCE",
        ),
    ];
    for (request, code) in cases {
        let out = run(&dir, request.as_bytes(), &signer);
        assert_eq!(refusal_code(&out), code, "{request}");
    }
    assert!(!marker.exists());
}

#[test]
fn oversize_request_is_malformed() {
    let dir = scratch();
    let signer = good_signer(&dir, "k", APPENDIX_SIGNATURE);
    let mut request = br#"{"dev":"d","nbf":1,"exp":2,"ent":[]}"#.to_vec();
    request.resize(65537, b' ');
    assert_eq!(
        refusal_code(&run(&dir, &request, &signer)),
        "MALFORMED_REQUEST"
    );
}

#[test]
fn signer_faults() {
    let dir = scratch();
    let request = APPENDIX_REQUEST.as_bytes();
    let long = "A".repeat(300);
    let bad_sig_tail = format!("{}R", "A".repeat(85)); // non-zero unused bits
    let faults: Vec<(&str, String)> = vec![
        ("exit", "exit 3".into()),
        ("no-newline", "printf k".into()),
        ("two-newlines", "printf 'k\\n\\n'".into()),
        ("long", format!("echo {long}")),
        ("bad-kid", "echo 'bad kid!'".into()),
        ("empty-kid", "echo".into()),
        (
            "short-sig",
            "case $1 in key-id) echo k;; sign) cat >/dev/null; echo AAAA;; esac".into(),
        ),
        (
            "bad-bits",
            format!("case $1 in key-id) echo k;; sign) cat >/dev/null; echo {bad_sig_tail};; esac"),
        ),
        (
            "sign-exit",
            "case $1 in key-id) echo k;; sign) cat >/dev/null; exit 1;; esac".into(),
        ),
        (
            "sign-padded",
            format!(
                "case $1 in key-id) echo k;; sign) cat >/dev/null; echo {}==;; esac",
                "A".repeat(86)
            ),
        ),
    ];
    for (name, body) in faults {
        let signer = script(&dir, name, &body);
        assert_eq!(
            refusal_code(&run(&dir, request, &signer)),
            "SIGNER_FAILED",
            "{name}"
        );
    }
    let missing = dir.join("does-not-exist");
    assert_eq!(refusal_code(&run(&dir, request, &missing)), "SIGNER_FAILED");
    let not_executable = dir.join("plain");
    fs::write(&not_executable, "x").unwrap();
    assert_eq!(
        refusal_code(&run(&dir, request, &not_executable)),
        "SIGNER_FAILED"
    );
}

#[test]
fn signer_that_hangs_is_killed_after_ten_seconds() {
    let dir = scratch();
    let signer = script(&dir, "hang", "exec sleep 30");
    let started = std::time::Instant::now();
    let out = run(&dir, APPENDIX_REQUEST.as_bytes(), &signer);
    assert_eq!(refusal_code(&out), "SIGNER_FAILED");
    let elapsed = started.elapsed().as_secs_f64();
    assert!((9.5..15.0).contains(&elapsed), "{elapsed}");
}

#[test]
fn usage_errors() {
    let dir = scratch();
    let bin = env!("CARGO_BIN_EXE_licence-issue");
    let signer = good_signer(&dir, "k", APPENDIX_SIGNATURE);
    let cases: Vec<Vec<PathBuf>> = vec![
        vec![],
        vec!["--request".into(), dir.join("request.json")],
        vec!["--signer-cmd".into(), signer.clone()],
        vec![
            "--request".into(),
            dir.join("missing"),
            "--signer-cmd".into(),
            signer.clone(),
        ],
        vec![
            "--request".into(),
            dir.clone(),
            "--signer-cmd".into(),
            signer.clone(),
        ],
        vec!["--bogus".into()],
    ];
    for args in cases {
        let out = Command::new(bin).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        assert!(out.stdout.is_empty());
        assert!(!out.stderr.is_empty());
    }
}
