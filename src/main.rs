use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use licence_issue::issue::issue;
use licence_issue::request::MAX_REQUEST_BYTES;

const USAGE: &str = "usage: licence-issue --request <request.json> --signer-cmd <signer>";

fn usage_error(message: &str) -> ExitCode {
    eprintln!("licence-issue: {message}\n{USAGE}");
    ExitCode::from(2)
}

fn parse_args() -> Result<(PathBuf, PathBuf), String> {
    let mut request = None;
    let mut signer = None;
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        let slot = match arg.to_str() {
            Some("--request") => &mut request,
            Some("--signer-cmd") => &mut signer,
            _ => return Err(format!("unexpected argument {arg:?}")),
        };
        let value: OsString = args
            .next()
            .ok_or_else(|| format!("{arg:?} needs a value"))?;
        if slot.replace(PathBuf::from(value)).is_some() {
            return Err(format!("{arg:?} given twice"));
        }
    }
    Ok((
        request.ok_or("--request is required")?,
        signer.ok_or("--signer-cmd is required")?,
    ))
}

fn main() -> ExitCode {
    let (request_path, signer) = match parse_args() {
        Ok(v) => v,
        Err(e) => return usage_error(&e),
    };
    // Read one byte past the limit: enough to tell that the request is too large.
    let mut bytes = Vec::new();
    let read = std::fs::File::open(&request_path)
        .and_then(|f| f.take(MAX_REQUEST_BYTES as u64 + 1).read_to_end(&mut bytes));
    if let Err(e) = read {
        return usage_error(&format!("cannot read {}: {e}", request_path.display()));
    }
    let (text, code) = match issue(&bytes, &signer) {
        Ok(licence) => (licence, 0),
        Err(refusal) => (refusal.to_line(), 1),
    };
    let mut stdout = std::io::stdout().lock();
    if stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .is_err()
    {
        return ExitCode::from(2);
    }
    ExitCode::from(code)
}
