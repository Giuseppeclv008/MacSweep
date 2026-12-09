//! Runs the `macsweep-release-sign` binary end to end and exercises its refusals.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output};

use tempfile::TempDir;

/// Runs the CLI with `args` inside `dir`.
fn cli(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_macsweep-release-sign"))
        .current_dir(dir)
        .args(args)
        .output()
        .expect("run macsweep-release-sign")
}

/// Asserts a failing exit and that stderr mentions `needle`.
fn assert_refused(dir: &Path, args: &[&str], needle: &str) {
    let output = cli(dir, args);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{args:?} unexpectedly succeeded");
    assert!(stderr.contains(needle), "{args:?} stderr: {stderr}");
}

/// Key generation, signing and verification round trip, then tampering is rejected.
#[test]
fn keygen_sign_verify_round_trip() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path();
    fs::write(dir.join("sums.txt"), "abc  file\n").unwrap();

    let keygen = cli(
        dir,
        &[
            "keygen",
            "--public-out",
            "keys/pub.json",
            "--secret-out",
            "keys/sec.json",
            "--key-id-prefix",
            "unit",
        ],
    );
    assert!(keygen.status.success(), "{keygen:?}");
    let mode = fs::metadata(dir.join("keys/sec.json"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "secret key must be owner-only");

    let sign_args = [
        "sign",
        "--payload",
        "sums.txt",
        "--secret-key",
        "keys/sec.json",
        "--out",
        "sig.json",
    ];
    assert!(cli(dir, &sign_args).status.success());

    let verify_args = [
        "verify",
        "--payload",
        "sums.txt",
        "--signature",
        "sig.json",
        "--public-key",
        "keys/pub.json",
    ];
    let verified = cli(dir, &verify_args);
    assert!(verified.status.success(), "{verified:?}");
    assert!(String::from_utf8_lossy(&verified.stdout).starts_with("VERIFIED sums.txt"));

    fs::write(dir.join("sums.txt"), "tampered\n").unwrap();
    assert!(!cli(dir, &verify_args).status.success());
}

/// Bad arguments and unreadable or malformed files are reported, never ignored.
#[test]
fn refuses_bad_usage_and_bad_files() {
    let temp = TempDir::new().unwrap();
    let dir = temp.path();
    fs::write(dir.join("junk.json"), "not json").unwrap();

    assert_refused(dir, &[], "missing subcommand");
    assert_refused(dir, &["explode"], "unknown subcommand");
    assert_refused(dir, &["keygen"], "--public-out");
    assert_refused(
        dir,
        &["keygen", "--public-out", "--secret-out"],
        "missing value",
    );
    assert_refused(
        dir,
        &[
            "keygen",
            "--public-out",
            "a",
            "--secret-out",
            "b",
            "--key-id-prefix",
        ],
        "missing value",
    );
    let sign = |payload: &str, key: &str| {
        [
            "sign",
            "--payload",
            payload,
            "--secret-key",
            key,
            "--out",
            "o",
        ]
        .map(str::to_owned)
    };
    for (payload, key, needle) in [
        ("missing", "junk.json", "failed to read payload"),
        ("junk.json", "missing", "failed to read secret key"),
        ("junk.json", "junk.json", "invalid secret key JSON"),
    ] {
        let args = sign(payload, key);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        assert_refused(dir, &args, needle);
    }
    for (payload, signature, key, needle) in [
        (
            "missing",
            "junk.json",
            "junk.json",
            "failed to read payload",
        ),
        (
            "junk.json",
            "missing",
            "junk.json",
            "failed to read signature",
        ),
        (
            "junk.json",
            "junk.json",
            "missing",
            "failed to read public key",
        ),
        (
            "junk.json",
            "junk.json",
            "junk.json",
            "invalid signature JSON",
        ),
    ] {
        assert_refused(
            dir,
            &[
                "verify",
                "--payload",
                payload,
                "--signature",
                signature,
                "--public-key",
                key,
            ],
            needle,
        );
    }
    assert!(cli(dir, &["--help"]).status.success());
}
