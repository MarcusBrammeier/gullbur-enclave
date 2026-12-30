//! Sign a release metadata file with the offline Ed25519 release key.
//!
//! Usage:
//!
//! ```text
//! GULLBUR_UPDATE_SIGNING_KEY=<64-hex seed | 128-hex seed||pubkey> \
//!   sign-release <metadata-path> <signature-output-path>
//! ```
//!
//! Reads the exact metadata bytes, signs them with Ed25519 and writes the
//! 128 lowercase hex signature characters to `<signature-output-path>` (the
//! `release.json.sig` release asset). The signing key is read only from the
//! environment and is never written to disk or printed. Missing/invalid keys
//! fail with a non-zero exit code.

use std::process::ExitCode;

const SIGNING_KEY_ENV: &str = "GULLBUR_UPDATE_SIGNING_KEY";

fn usage() -> &'static str {
    "usage: GULLBUR_UPDATE_SIGNING_KEY=<64 or 128 hex chars> \
     sign-release <metadata-path> <signature-output-path>"
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|arg| arg == "-h" || arg == "--help") {
        println!("{}", usage());
        return Ok(());
    }
    if args.len() != 2 {
        return Err(format!("expected 2 arguments; {}", usage()));
    }
    let metadata_path = &args[0];
    let signature_path = &args[1];

    let raw_key = std::env::var(SIGNING_KEY_ENV).map_err(|_| {
        format!("{SIGNING_KEY_ENV} is not set (expected a hex Ed25519 signing seed)")
    })?;
    let seed = update_checker::parse_signing_key_hex(&raw_key)
        .map_err(|err| format!("invalid {SIGNING_KEY_ENV}: {err}"))?;

    let metadata = std::fs::read(metadata_path)
        .map_err(|err| format!("failed to read metadata file {metadata_path:?}: {err}"))?;
    let signature = update_checker::sign_release_metadata(&seed, &metadata);
    if signature.len() != 128 {
        return Err(format!(
            "internal error: signature is {} hex chars, expected 128",
            signature.len()
        ));
    }
    std::fs::write(signature_path, signature.as_bytes())
        .map_err(|err| format!("failed to write signature file {signature_path:?}: {err}"))?;
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("sign-release: {err}");
            ExitCode::from(2)
        }
    }
}
