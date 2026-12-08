//! The signer command (SPEC.md section 4). The issuer holds no key: every signature comes from here.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crate::request::is_identifier;
use crate::{Refusal, b64};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_OUTPUT: usize = 256;

fn failed(what: impl Into<String>) -> Refusal {
    Refusal::new("SIGNER_FAILED", what)
}

/// Runs the signer directly, not through a shell, and returns its stdout.
fn run(signer: &Path, args: &[&str], stdin: Option<&[u8]>) -> Result<Vec<u8>, Refusal> {
    // The signer is a path: a name with no slash is looked up in the current folder, not in PATH.
    let program: PathBuf = if signer.components().count() == 1 && !signer.is_absolute() {
        Path::new(".").join(signer)
    } else {
        signer.to_path_buf()
    };
    let mut child = Command::new(&program)
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| failed(format!("cannot start the signer: {e}")))?;
    let started = Instant::now();

    let writer = stdin.map(|bytes| {
        let mut pipe = child.stdin.take().expect("stdin is piped");
        let bytes = bytes.to_vec();
        // A signer that exits without reading everything is judged by its exit status and output.
        thread::spawn(move || {
            let _ = pipe.write_all(&bytes);
        })
    });

    let mut out = child.stdout.take().expect("stdout is piped");
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let mut buf = Vec::new();
        let result = out
            .by_ref()
            .take(MAX_OUTPUT as u64 + 1)
            .read_to_end(&mut buf)
            .map(|_| buf);
        let _ = tx.send(result);
    });

    let kill = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
    };

    let mut output: Option<Vec<u8>> = None;
    let status = loop {
        if output.is_none() {
            match rx.try_recv() {
                Ok(Ok(buf)) => {
                    if buf.len() > MAX_OUTPUT {
                        kill(&mut child);
                        return Err(failed("the signer printed more than 256 bytes"));
                    }
                    output = Some(buf);
                }
                Ok(Err(e)) => {
                    kill(&mut child);
                    return Err(failed(format!("cannot read the signer's output: {e}")));
                }
                Err(_) => {}
            }
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(e) => {
                kill(&mut child);
                return Err(failed(format!("cannot wait for the signer: {e}")));
            }
        }
        if started.elapsed() >= TIMEOUT {
            kill(&mut child);
            return Err(failed("the signer did not exit within 10 seconds"));
        }
        thread::sleep(Duration::from_millis(2));
    };
    drop(writer);
    if !status.success() {
        return Err(failed(format!("the signer exited with {status}")));
    }
    let output = match output {
        Some(buf) => buf,
        None => {
            let left = TIMEOUT.saturating_sub(started.elapsed());
            match rx.recv_timeout(left) {
                Ok(Ok(buf)) => buf,
                _ => return Err(failed("the signer's output did not end in time")),
            }
        }
    };
    if output.len() > MAX_OUTPUT {
        return Err(failed("the signer printed more than 256 bytes"));
    }
    Ok(output)
}

/// One line of output: the text and a single newline, nothing else.
fn one_line(output: Vec<u8>) -> Result<String, Refusal> {
    let text = String::from_utf8(output).map_err(|_| failed("the signer's output is not ASCII"))?;
    match text.strip_suffix('\n') {
        Some(line) if !line.contains('\n') => Ok(line.to_string()),
        _ => Err(failed(
            "the signer's output is not one line ending in a newline",
        )),
    }
}

/// `<signer> key-id`
pub fn key_id(signer: &Path) -> Result<String, Refusal> {
    let kid = one_line(run(signer, &["key-id"], None)?)?;
    if !is_identifier(&kid) {
        return Err(failed("the signer's key ID breaks the value rules"));
    }
    Ok(kid)
}

/// `<signer> sign <kid>`, with the signing input on stdin. Returns the base64url signature.
pub fn sign(signer: &Path, kid: &str, signing_input: &[u8]) -> Result<String, Refusal> {
    let signature = one_line(run(signer, &["sign", kid], Some(signing_input))?)?;
    match b64::decode(&signature) {
        Some(bytes) if bytes.len() == 64 => Ok(signature),
        _ => Err(failed(
            "the signer's signature is not 64 bytes of base64url",
        )),
    }
}
