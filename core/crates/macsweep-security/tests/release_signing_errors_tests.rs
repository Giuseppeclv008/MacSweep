//! Every way a key or signature bundle can be malformed is refused with a readable reason.

use macsweep_security::release_signing::{
    decode_hex, encode_hex, generate_hybrid_keypair, sign_release_payload, verify_release_payload,
    DEFAULT_SIGNATURE_CONTEXT,
};

/// Hex decoding accepts either case and refuses odd lengths and foreign characters.
#[test]
fn hex_round_trip_and_rejections() {
    assert_eq!(decode_hex(" 0aFF ").unwrap(), vec![0x0a, 0xff]);
    assert_eq!(encode_hex(&[0x0a, 0xff]), "0aff");
    for bad in ["abc", "zz"] {
        let message = decode_hex(bad).unwrap_err().to_string();
        assert!(message.contains("invalid hex"), "{message}");
    }
}

/// Wrong version, scheme, key id, context or key material stops signing and verification.
#[test]
fn malformed_bundles_are_refused() {
    let (public, secret) = generate_hybrid_keypair("unit").unwrap();
    let payload = b"payload";
    let signature = sign_release_payload(payload, &secret, DEFAULT_SIGNATURE_CONTEXT).unwrap();

    let long_context = "x".repeat(256);
    for context in ["   ", long_context.as_str()] {
        assert!(sign_release_payload(payload, &secret, context).is_err());
    }

    let mutations: [fn(&mut macsweep_security::release_signing::HybridSecretKeyBundle); 5] = [
        |s| s.version = 99,
        |s| s.scheme = "other".to_owned(),
        |s| s.key_id = " ".to_owned(),
        |s| s.ed25519_secret_key_hex = "00".to_owned(),
        |s| s.ml_dsa_65_secret_key_hex = "00".to_owned(),
    ];
    for mutate in mutations {
        let mut broken = secret.clone();
        mutate(&mut broken);
        let error = sign_release_payload(payload, &broken, DEFAULT_SIGNATURE_CONTEXT).unwrap_err();
        assert!(!error.to_string().is_empty());
    }

    let verify = |public: &_, signature: &_| {
        verify_release_payload(payload, signature, public, Some(DEFAULT_SIGNATURE_CONTEXT))
    };
    assert!(verify(&public, &signature).unwrap().valid);

    for version_or_scheme in 0..2 {
        let mut broken_signature = signature.clone();
        let mut broken_public = public.clone();
        if version_or_scheme == 0 {
            broken_signature.version = 99;
            broken_public.version = 99;
        } else {
            broken_signature.scheme = "other".to_owned();
            broken_public.scheme = "other".to_owned();
        }
        assert!(verify(&public, &broken_signature).is_err());
        assert!(verify(&broken_public, &signature).is_err());
    }

    let mut unconfigured = public.clone();
    unconfigured.configured = false;
    let message = verify(&unconfigured, &signature).unwrap_err().to_string();
    assert!(message.contains("not configured"), "{message}");

    let mut anonymous = public.clone();
    anonymous.key_id = String::new();
    assert!(verify(&anonymous, &signature).is_err());

    // A signature that does not match must never be reported as valid.
    let mutations: [fn(&mut macsweep_security::release_signing::HybridSignatureBundle); 5] = [
        |s| s.key_id = "someone-else".to_owned(),
        |s| s.context = "another-context".to_owned(),
        |s| s.payload_sha256_hex = "00".repeat(32),
        |s| s.ed25519_signature_hex = "00".repeat(64),
        |s| s.ml_dsa_65_signature_hex = "00".to_owned(),
    ];
    for mutate in mutations {
        let mut broken = signature.clone();
        mutate(&mut broken);
        let accepted = verify(&public, &broken).map(|v| v.valid).unwrap_or(false);
        assert!(!accepted);
    }
}
