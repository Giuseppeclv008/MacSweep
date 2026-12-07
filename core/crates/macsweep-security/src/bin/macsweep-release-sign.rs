//! CLI helper for MacSweep hybrid `Ed25519 + ML-DSA-65` release signing and verification.

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::ExitCode;

use macsweep_security::release_signing::{
    generate_hybrid_keypair, sign_release_payload, verify_release_payload, HybridPublicKeyBundle,
    HybridSecretKeyBundle, HybridSignatureBundle, DEFAULT_SIGNATURE_CONTEXT,
};

/// Prints CLI usage instructions to stderr.
fn print_usage() {
    eprintln!(
        "Usage:\n  \
         macsweep-release-sign keygen --public-out <pub.json> --secret-out <sec.json> [--key-id-prefix <prefix>]\n  \
         macsweep-release-sign sign --payload <SHA256SUMS.txt> --secret-key <sec.json> --out <sig.json> [--context <ctx>]\n  \
         macsweep-release-sign verify --payload <SHA256SUMS.txt> --signature <sig.json> --public-key <pub.json> [--context <ctx>]"
    );
}

/// Returns the value following a `--flag` CLI argument.
fn parse_flag_value(args: &[String], flag: &str) -> Result<String, String> {
    let pos = args
        .iter()
        .position(|arg| arg == flag)
        .ok_or_else(|| format!("missing required flag {flag}"))?;
    let value = args
        .get(pos + 1)
        .ok_or_else(|| format!("missing value for {flag}"))?;
    if value.starts_with("--") {
        return Err(format!("missing value for {flag}"));
    }
    Ok(value.clone())
}

/// Returns an optional value following a `--flag` CLI argument.
fn parse_optional_flag_value(args: &[String], flag: &str) -> Result<Option<String>, String> {
    let Some(pos) = args.iter().position(|arg| arg == flag) else {
        return Ok(None);
    };
    let value = args
        .get(pos + 1)
        .ok_or_else(|| format!("missing value for {flag}"))?;
    if value.starts_with("--") {
        return Err(format!("missing value for {flag}"));
    }
    Ok(Some(value.clone()))
}

/// Writes UTF-8 content to a file with `0o600` owner-only permissions when `restricted` is set.
fn write_output_file(path: &Path, content: &str, restricted: bool) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("failed to create directory {}: {err}", parent.display()))?;
        }
    }

    if restricted {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true).mode(0o600);
        let mut file = options
            .open(path)
            .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
        file.write_all(content.as_bytes())
            .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
        return Ok(());
    }

    fs::write(path, content).map_err(|err| format!("failed to write {}: {err}", path.display()))
}

/// Handles the `keygen` subcommand to generate hybrid `Ed25519 + ML-DSA-65` key bundles.
fn run_keygen(args: &[String]) -> Result<(), String> {
    let public_out = parse_flag_value(args, "--public-out")?;
    let secret_out = parse_flag_value(args, "--secret-out")?;
    let prefix = parse_optional_flag_value(args, "--key-id-prefix")?
        .unwrap_or_else(|| "macsweep-release".to_owned());

    let (public_bundle, secret_bundle) =
        generate_hybrid_keypair(&prefix).map_err(|err| err.to_string())?;

    let public_json = serde_json::to_string_pretty(&public_bundle)
        .map_err(|err| format!("serialize public key: {err}"))?;
    let mut secret_json = serde_json::to_string_pretty(&secret_bundle)
        .map_err(|err| format!("serialize secret key: {err}"))?;

    write_output_file(Path::new(&public_out), &(public_json + "\n"), false)?;
    let secret_write =
        write_output_file(Path::new(&secret_out), &(secret_json.clone() + "\n"), true);
    secret_json.clear();
    secret_write?;

    println!(
        "Generated hybrid Ed25519 + ML-DSA-65 keypair (key_id: {})",
        public_bundle.key_id
    );
    Ok(())
}

/// Handles the `sign` subcommand to sign a release manifest file.
fn run_sign(args: &[String]) -> Result<(), String> {
    let payload_path = parse_flag_value(args, "--payload")?;
    let secret_path = parse_flag_value(args, "--secret-key")?;
    let out_path = parse_flag_value(args, "--out")?;
    let context = parse_optional_flag_value(args, "--context")?
        .unwrap_or_else(|| DEFAULT_SIGNATURE_CONTEXT.to_owned());

    let payload = fs::read(&payload_path)
        .map_err(|err| format!("failed to read payload {payload_path}: {err}"))?;
    let mut secret_raw = fs::read_to_string(&secret_path)
        .map_err(|err| format!("failed to read secret key {secret_path}: {err}"))?;
    let secret_bundle: HybridSecretKeyBundle = serde_json::from_str(&secret_raw)
        .map_err(|err| format!("invalid secret key JSON: {err}"))?;
    secret_raw.clear();

    let signature =
        sign_release_payload(&payload, &secret_bundle, &context).map_err(|err| err.to_string())?;
    let signature_json = serde_json::to_string_pretty(&signature)
        .map_err(|err| format!("serialize signature: {err}"))?;

    write_output_file(Path::new(&out_path), &(signature_json + "\n"), false)?;
    println!(
        "Signed {} with {} (key_id: {})",
        payload_path, signature.scheme, signature.key_id
    );
    Ok(())
}

/// Handles the `verify` subcommand to validate a detached hybrid signature against a public key.
fn run_verify(args: &[String]) -> Result<(), String> {
    let payload_path = parse_flag_value(args, "--payload")?;
    let signature_path = parse_flag_value(args, "--signature")?;
    let public_key_path = parse_flag_value(args, "--public-key")?;
    let expected_context = parse_optional_flag_value(args, "--context")?
        .unwrap_or_else(|| DEFAULT_SIGNATURE_CONTEXT.to_owned());

    let payload = fs::read(&payload_path)
        .map_err(|err| format!("failed to read payload {payload_path}: {err}"))?;
    let signature_raw = fs::read_to_string(&signature_path)
        .map_err(|err| format!("failed to read signature {signature_path}: {err}"))?;
    let public_raw = fs::read_to_string(&public_key_path)
        .map_err(|err| format!("failed to read public key {public_key_path}: {err}"))?;

    let signature: HybridSignatureBundle = serde_json::from_str(&signature_raw)
        .map_err(|err| format!("invalid signature JSON: {err}"))?;
    let public_key: HybridPublicKeyBundle = serde_json::from_str(&public_raw)
        .map_err(|err| format!("invalid public key JSON: {err}"))?;

    let verification =
        verify_release_payload(&payload, &signature, &public_key, Some(&expected_context))
            .map_err(|err| err.to_string())?;

    if !verification.valid {
        return Err(verification
            .reason
            .unwrap_or_else(|| "hybrid release signature verification failed".to_owned()));
    }

    println!(
        "VERIFIED {} (scheme={}, key_id={}, ed25519={}, ml_dsa_65={})",
        payload_path,
        verification.scheme,
        verification.key_id,
        verification.ed25519_valid,
        verification.ml_dsa_65_valid
    );
    Ok(())
}

/// Dispatches CLI subcommands (`keygen`, `sign`, `verify`).
fn run_cli(args: &[String]) -> Result<(), String> {
    let Some(subcommand) = args.get(1).map(String::as_str) else {
        print_usage();
        return Err("missing subcommand".to_owned());
    };
    let rest = &args[2..];
    match subcommand {
        "keygen" => run_keygen(rest),
        "sign" => run_sign(rest),
        "verify" => run_verify(rest),
        "--help" | "-h" | "help" => {
            print_usage();
            Ok(())
        }
        other => {
            print_usage();
            Err(format!("unknown subcommand '{other}'"))
        }
    }
}

/// Entry point for `macsweep-release-sign`.
fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match run_cli(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}
