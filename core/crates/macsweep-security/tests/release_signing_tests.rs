//! Unit tests for hybrid `Ed25519 + ML-DSA-65` release signing and verification.

use macsweep_security::release_signing::{
    decode_hex, encode_hex, generate_hybrid_keypair, is_bundled_public_key_configured,
    sign_release_payload, verify_release_payload, verify_release_payload_json,
    HybridPublicKeyBundle, ReleaseSigningError, DEFAULT_SIGNATURE_CONTEXT, HYBRID_SIGNATURE_SCHEME,
    HYBRID_SIGNING_SCHEMA_VERSION,
};

#[test]
/// Verifies that freshly generated hybrid keys sign and validate a SHA256SUMS manifest cleanly.
fn hybrid_sign_and_verify_roundtrip_succeeds() {
    let (pub_key, sec_key) = generate_hybrid_keypair("test-release").expect("keygen succeeds");
    let payload = b"0123456789abcdef  MacSweep-v1.0.0-arm64.zip\n";

    let signature =
        sign_release_payload(payload, &sec_key, DEFAULT_SIGNATURE_CONTEXT).expect("sign succeeds");
    let result = verify_release_payload(
        payload,
        &signature,
        &pub_key,
        Some(DEFAULT_SIGNATURE_CONTEXT),
    )
    .expect("verify returns result");

    assert!(result.valid);
    assert!(result.ed25519_valid);
    assert!(result.ml_dsa_65_valid);
    assert_eq!(result.scheme, HYBRID_SIGNATURE_SCHEME);
    assert_eq!(result.key_id, pub_key.key_id);
    assert!(result.reason.is_none());
}

#[test]
/// Verifies that mutating even one byte of the signed manifest invalidates both signatures.
fn tampered_payload_fails_both_algorithms() {
    let (pub_key, sec_key) = generate_hybrid_keypair("test").expect("keygen succeeds");
    let payload = b"aaaa  MacSweep.zip\n";
    let tampered = b"aaab  MacSweep.zip\n";

    let signature =
        sign_release_payload(payload, &sec_key, DEFAULT_SIGNATURE_CONTEXT).expect("sign succeeds");
    let result = verify_release_payload(
        tampered,
        &signature,
        &pub_key,
        Some(DEFAULT_SIGNATURE_CONTEXT),
    )
    .expect("verify returns result");

    assert!(!result.valid);
    assert!(!result.ed25519_valid);
    assert!(!result.ml_dsa_65_valid);
    assert!(result.reason.is_some());
}

#[test]
/// Ensures non-short-circuiting verification rejects a corrupted Ed25519 signature while still evaluating ML-DSA-65.
fn tampered_ed25519_component_fails_overall_but_evaluates_ml_dsa() {
    let (pub_key, sec_key) = generate_hybrid_keypair("test").expect("keygen succeeds");
    let payload = b"checksums";
    let mut signature =
        sign_release_payload(payload, &sec_key, DEFAULT_SIGNATURE_CONTEXT).expect("sign succeeds");

    let mut ed_bytes = decode_hex(&signature.ed25519_signature_hex).expect("hex decode");
    ed_bytes[0] ^= 0xff;
    signature.ed25519_signature_hex = encode_hex(&ed_bytes);

    let result = verify_release_payload(
        payload,
        &signature,
        &pub_key,
        Some(DEFAULT_SIGNATURE_CONTEXT),
    )
    .expect("verify returns result");

    assert!(!result.valid);
    assert!(!result.ed25519_valid);
    assert!(result.ml_dsa_65_valid);
}

#[test]
/// Ensures non-short-circuiting verification rejects a corrupted ML-DSA-65 signature even when Ed25519 is valid.
fn tampered_ml_dsa_component_fails_overall_while_ed25519_passes() {
    let (pub_key, sec_key) = generate_hybrid_keypair("test").expect("keygen succeeds");
    let payload = b"checksums";
    let mut signature =
        sign_release_payload(payload, &sec_key, DEFAULT_SIGNATURE_CONTEXT).expect("sign succeeds");

    let mut ml_bytes = decode_hex(&signature.ml_dsa_65_signature_hex).expect("hex decode");
    ml_bytes[42] ^= 0xff;
    signature.ml_dsa_65_signature_hex = encode_hex(&ml_bytes);

    let result = verify_release_payload(
        payload,
        &signature,
        &pub_key,
        Some(DEFAULT_SIGNATURE_CONTEXT),
    )
    .expect("verify returns result");

    assert!(!result.valid);
    assert!(result.ed25519_valid);
    assert!(!result.ml_dsa_65_valid);
}

#[test]
/// Rejects signatures created for a different domain context or mismatched key ID.
fn mismatched_context_and_key_id_are_rejected() {
    let (pub_key, sec_key) = generate_hybrid_keypair("primary").expect("keygen succeeds");
    let (other_pub_key, _) = generate_hybrid_keypair("other").expect("keygen succeeds");
    let payload = b"manifest";
    let signature =
        sign_release_payload(payload, &sec_key, "custom-context-v1").expect("sign succeeds");

    let wrong_context = verify_release_payload(
        payload,
        &signature,
        &pub_key,
        Some(DEFAULT_SIGNATURE_CONTEXT),
    )
    .expect("verify returns result");
    assert!(!wrong_context.valid);
    assert!(wrong_context
        .reason
        .as_deref()
        .unwrap_or_default()
        .contains("context"));

    let wrong_key = verify_release_payload(
        payload,
        &signature,
        &other_pub_key,
        Some("custom-context-v1"),
    )
    .expect("verify returns result");
    assert!(!wrong_key.valid);
    assert!(!wrong_key.ed25519_valid);
    assert!(!wrong_key.ml_dsa_65_valid);
}

#[test]
/// Rejects verification when the public key bundle marks `configured: false`.
fn unconfigured_public_key_returns_not_configured_error() {
    let (_pub_key, sec_key) = generate_hybrid_keypair("test").expect("keygen succeeds");
    let payload = b"manifest";
    let signature =
        sign_release_payload(payload, &sec_key, DEFAULT_SIGNATURE_CONTEXT).expect("sign succeeds");
    let signature_json = serde_json::to_string(&signature).expect("serialize signature");

    let unconfigured = HybridPublicKeyBundle {
        version: HYBRID_SIGNING_SCHEMA_VERSION,
        scheme: HYBRID_SIGNATURE_SCHEME.to_owned(),
        configured: false,
        key_id: "unconfigured".to_owned(),
        ed25519_public_key_hex: String::new(),
        ml_dsa_65_public_key_hex: String::new(),
    };
    let unconfigured_json =
        serde_json::to_string(&unconfigured).expect("serialize unconfigured key");

    let err = verify_release_payload_json(
        payload,
        &signature_json,
        Some(&unconfigured_json),
        Some(DEFAULT_SIGNATURE_CONTEXT),
    )
    .expect_err("must reject unconfigured key");
    assert!(matches!(err, ReleaseSigningError::PublicKeyNotConfigured));
}

#[test]
/// Ensures `HybridSecretKeyBundle` redacts secret hex strings in `Debug` output and bundled key boots cleanly.
fn secret_key_debug_is_redacted_and_bundled_key_state_is_readable() {
    let (_pub_key, sec_key) = generate_hybrid_keypair("redact").expect("keygen succeeds");
    let debug_text = format!("{sec_key:?}");
    assert!(debug_text.contains("[REDACTED]"));
    assert!(!debug_text.contains(&sec_key.ed25519_secret_key_hex));
    assert!(!debug_text.contains(&sec_key.ml_dsa_65_secret_key_hex));

    // Bootstrap repo key defaults to unconfigured until maintainer provisions an offline keypair.
    let _configured = is_bundled_public_key_configured();
}
