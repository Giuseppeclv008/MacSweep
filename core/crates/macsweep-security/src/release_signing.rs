//! Hybrid post-quantum release signing and verification (`Ed25519 + ML-DSA-65`).
//!
//! Uses a non-short-circuiting dual-signature scheme combining classical
//! `Ed25519` (`ed25519-compact`) with NIST FIPS 204 `ML-DSA-65` (`fips204`).
//! Verification succeeds if and only if **both** signatures validate cleanly
//! against the pinned public key bundle and expected domain context.

use std::fmt;

use ed25519_compact::{
    KeyPair as Ed25519KeyPair, PublicKey as Ed25519PublicKey, SecretKey as Ed25519SecretKey,
    Signature as Ed25519Signature,
};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Signer, Verifier};
use macsweep_domain::models::ReleaseSignatureVerification;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Current schema version for hybrid release keys and signatures.
pub const HYBRID_SIGNING_SCHEMA_VERSION: u32 = 1;

/// Canonical hybrid algorithm identifier written into bundles and verification results.
pub const HYBRID_SIGNATURE_SCHEME: &str = "ed25519+ml-dsa-65";

/// Default domain-separation context for signing MacSweep `SHA256SUMS.txt` manifests.
pub const DEFAULT_SIGNATURE_CONTEXT: &str = "macsweep-release-sha256sums-v1";

/// Pinned public key bundle JSON embedded at compile time from `resources/release-signing-pub.json`.
pub const BUNDLED_RELEASE_PUBLIC_KEY_JSON: &str =
    include_str!("../../../../resources/release-signing-pub.json");

const ED25519_DOMAIN_PREFIX: &[u8] = b"MacSweep-Hybrid-Ed25519-v1\0";
const MAX_ML_DSA_CONTEXT_BYTES: usize = 255;

/// Public key bundle for verifying MacSweep release manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridPublicKeyBundle {
    pub version: u32,
    pub scheme: String,
    #[serde(default = "default_configured_true")]
    pub configured: bool,
    pub key_id: String,
    pub ed25519_public_key_hex: String,
    pub ml_dsa_65_public_key_hex: String,
}

/// Secret key bundle kept offline (or in a protected CI secret) for signing releases.
#[derive(Clone, Serialize, Deserialize)]
pub struct HybridSecretKeyBundle {
    pub version: u32,
    pub scheme: String,
    pub key_id: String,
    pub ed25519_secret_key_hex: String,
    pub ml_dsa_65_secret_key_hex: String,
}

impl fmt::Debug for HybridSecretKeyBundle {
    /// Formats [`HybridSecretKeyBundle`] without exposing raw secret key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSecretKeyBundle")
            .field("version", &self.version)
            .field("scheme", &self.scheme)
            .field("key_id", &self.key_id)
            .field("ed25519_secret_key_hex", &"[REDACTED]")
            .field("ml_dsa_65_secret_key_hex", &"[REDACTED]")
            .finish()
    }
}

impl Drop for HybridSecretKeyBundle {
    /// Overwrites and clears hex secret buffers when the key bundle is dropped.
    fn drop(&mut self) {
        scrub_string(&mut self.ed25519_secret_key_hex);
        scrub_string(&mut self.ml_dsa_65_secret_key_hex);
    }
}

/// Detached hybrid signature manifest (`SHA256SUMS.txt.pqc.sig.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSignatureBundle {
    pub version: u32,
    pub scheme: String,
    pub key_id: String,
    pub context: String,
    pub payload_sha256_hex: String,
    pub ed25519_signature_hex: String,
    pub ml_dsa_65_signature_hex: String,
}

/// Errors raised during hybrid key generation, signing, or parsing.
#[derive(Debug)]
pub enum ReleaseSigningError {
    /// Pinned or supplied public key bundle is marked unconfigured or missing key material.
    PublicKeyNotConfigured,
    /// Schema version is unsupported.
    UnsupportedVersion(u32),
    /// Algorithm scheme does not match `ed25519+ml-dsa-65`.
    UnsupportedScheme(String),
    /// Signing context violates FIPS 204 length or emptiness constraints.
    InvalidContext(String),
    /// Key ID was empty when required.
    EmptyKeyId,
    /// Hex encoding or decoding failed.
    InvalidHex(String),
    /// Key or signature byte slice length did not match algorithm specification.
    InvalidKeyMaterial(String),
    /// JSON serialization or deserialization failed.
    Json(serde_json::Error),
    /// Underlying key generation or signing primitive failed.
    CryptoFailure(String),
}

impl fmt::Display for ReleaseSigningError {
    /// Formats a human-readable description of a release signing or verification error.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PublicKeyNotConfigured => {
                write!(f, "release signing public key is not configured")
            }
            Self::UnsupportedVersion(version) => {
                write!(f, "unsupported hybrid signing schema version: {version}")
            }
            Self::UnsupportedScheme(scheme) => {
                write!(f, "unsupported signature scheme: {scheme}")
            }
            Self::InvalidContext(reason) => write!(f, "invalid signature context: {reason}"),
            Self::EmptyKeyId => write!(f, "key_id must not be empty"),
            Self::InvalidHex(reason) => write!(f, "invalid hex encoding: {reason}"),
            Self::InvalidKeyMaterial(reason) => {
                write!(
                    f,
                    "invalid cryptographic key or signature material: {reason}"
                )
            }
            Self::Json(err) => write!(f, "JSON serialization error: {err}"),
            Self::CryptoFailure(reason) => write!(f, "cryptographic operation failed: {reason}"),
        }
    }
}

impl std::error::Error for ReleaseSigningError {}

impl From<serde_json::Error> for ReleaseSigningError {
    /// Converts a `serde_json::Error` into [`ReleaseSigningError::Json`].
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}

/// Default helper so bundles omitting `configured` are treated as active.
fn default_configured_true() -> bool {
    true
}

/// Scrubs a `String` buffer by overwriting its capacity with zero bytes before clearing.
fn scrub_string(secret: &mut String) {
    let len = secret.len();
    secret.clear();
    if len > 0 {
        secret.push_str(&"\0".repeat(len));
        secret.clear();
    }
}

/// Encodes raw bytes as lowercase hexadecimal characters.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a hexadecimal string (ignoring ASCII whitespace around the value) into bytes.
pub fn decode_hex(hex: &str) -> Result<Vec<u8>, ReleaseSigningError> {
    let trimmed = hex.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err(ReleaseSigningError::InvalidHex(
            "odd hexadecimal string length".to_owned(),
        ));
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for &[hi_byte, lo_byte] in bytes.as_chunks::<2>().0 {
        let hi = decode_nibble(hi_byte)?;
        let lo = decode_nibble(lo_byte)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Converts one ASCII hex digit into its 4-bit numeric value.
fn decode_nibble(byte: u8) -> Result<u8, ReleaseSigningError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ReleaseSigningError::InvalidHex(format!(
            "unexpected character '{}'",
            byte as char
        ))),
    }
}

/// Computes lowercase SHA-256 hex digest of an arbitrary payload.
fn sha256_hex(payload: &[u8]) -> String {
    let digest = Sha256::digest(payload);
    encode_hex(&digest)
}

/// Validates and normalizes the signing context string.
fn validate_context(context: &str) -> Result<&str, ReleaseSigningError> {
    let trimmed = context.trim();
    if trimmed.is_empty() {
        return Err(ReleaseSigningError::InvalidContext(
            "context must not be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_ML_DSA_CONTEXT_BYTES {
        return Err(ReleaseSigningError::InvalidContext(format!(
            "context exceeds FIPS 204 255-byte limit ({} bytes)",
            trimmed.len()
        )));
    }
    Ok(trimmed)
}

/// Builds a domain-separated canonical Ed25519 signing input binding context and key ID.
fn build_ed25519_domain_message(context: &str, key_id: &str, payload: &[u8]) -> Vec<u8> {
    let context_bytes = context.as_bytes();
    let key_id_bytes = key_id.as_bytes();
    let mut message = Vec::with_capacity(
        ED25519_DOMAIN_PREFIX.len()
            + 2
            + context_bytes.len()
            + 2
            + key_id_bytes.len()
            + 8
            + payload.len(),
    );
    message.extend_from_slice(ED25519_DOMAIN_PREFIX);
    message.extend_from_slice(&(context_bytes.len() as u16).to_le_bytes());
    message.extend_from_slice(context_bytes);
    message.extend_from_slice(&(key_id_bytes.len() as u16).to_le_bytes());
    message.extend_from_slice(key_id_bytes);
    message.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    message.extend_from_slice(payload);
    message
}

/// Parses and validates a fixed-size byte array from a hex field.
fn decode_fixed_hex<const N: usize>(
    hex: &str,
    field_name: &str,
) -> Result<[u8; N], ReleaseSigningError> {
    let raw = decode_hex(hex)?;
    let len = raw.len();
    raw.try_into().map_err(|_| {
        ReleaseSigningError::InvalidKeyMaterial(format!(
            "{field_name} expected {N} bytes, got {len}"
        ))
    })
}

/// Parses and checks whether the compile-time bundled release public key is configured.
pub fn is_bundled_public_key_configured() -> bool {
    parse_bundled_public_key()
        .map(|bundle| bundle.configured)
        .unwrap_or(false)
}

/// Deserializes the compile-time bundled public key JSON without requiring it to be active.
pub fn parse_bundled_public_key() -> Result<HybridPublicKeyBundle, ReleaseSigningError> {
    Ok(serde_json::from_str(BUNDLED_RELEASE_PUBLIC_KEY_JSON)?)
}

/// Generates a fresh hybrid `Ed25519 + ML-DSA-65` keypair for release signing.
///
/// If `key_id_prefix` is empty, `"macsweep-release"` is used and combined with a
/// short SHA-256 fingerprint of both public keys.
pub fn generate_hybrid_keypair(
    key_id_prefix: &str,
) -> Result<(HybridPublicKeyBundle, HybridSecretKeyBundle), ReleaseSigningError> {
    let ed_pair = Ed25519KeyPair::generate();
    let (ml_pk, ml_sk) = ml_dsa_65::try_keygen()
        .map_err(|err| ReleaseSigningError::CryptoFailure(format!("ML-DSA-65 keygen: {err}")))?;

    let ed_pk_bytes = ed_pair.pk.as_ref();
    let mut ed_sk_bytes = *ed_pair.sk;
    let ml_pk_bytes = ml_pk.into_bytes();
    let mut ml_sk_bytes = ml_sk.into_bytes();

    let mut fingerprint_hasher = Sha256::new();
    fingerprint_hasher.update(ed_pk_bytes);
    fingerprint_hasher.update(ml_pk_bytes);
    let fingerprint_hex = encode_hex(&fingerprint_hasher.finalize());
    let prefix = key_id_prefix.trim();
    let effective_prefix = if prefix.is_empty() {
        "macsweep-release"
    } else {
        prefix
    };
    let key_id = format!("{effective_prefix}-{}", &fingerprint_hex[..12]);

    let public_bundle = HybridPublicKeyBundle {
        version: HYBRID_SIGNING_SCHEMA_VERSION,
        scheme: HYBRID_SIGNATURE_SCHEME.to_owned(),
        configured: true,
        key_id: key_id.clone(),
        ed25519_public_key_hex: encode_hex(ed_pk_bytes),
        ml_dsa_65_public_key_hex: encode_hex(&ml_pk_bytes),
    };

    let secret_bundle = HybridSecretKeyBundle {
        version: HYBRID_SIGNING_SCHEMA_VERSION,
        scheme: HYBRID_SIGNATURE_SCHEME.to_owned(),
        key_id,
        ed25519_secret_key_hex: encode_hex(&ed_sk_bytes),
        ml_dsa_65_secret_key_hex: encode_hex(&ml_sk_bytes),
    };

    ed_sk_bytes.fill(0);
    ml_sk_bytes.fill(0);

    Ok((public_bundle, secret_bundle))
}

/// Signs raw release manifest bytes (`SHA256SUMS.txt`) using both `Ed25519` and `ML-DSA-65`.
pub fn sign_release_payload(
    payload: &[u8],
    secret_key: &HybridSecretKeyBundle,
    context: &str,
) -> Result<HybridSignatureBundle, ReleaseSigningError> {
    if secret_key.version != HYBRID_SIGNING_SCHEMA_VERSION {
        return Err(ReleaseSigningError::UnsupportedVersion(secret_key.version));
    }
    if secret_key.scheme != HYBRID_SIGNATURE_SCHEME {
        return Err(ReleaseSigningError::UnsupportedScheme(
            secret_key.scheme.clone(),
        ));
    }
    if secret_key.key_id.trim().is_empty() {
        return Err(ReleaseSigningError::EmptyKeyId);
    }
    let normalized_context = validate_context(context)?;

    let mut ed_sk_raw = decode_hex(&secret_key.ed25519_secret_key_hex)?;
    let ed_sk = Ed25519SecretKey::from_slice(&ed_sk_raw).map_err(|err| {
        ed_sk_raw.fill(0);
        ReleaseSigningError::InvalidKeyMaterial(format!("Ed25519 secret key: {err}"))
    })?;
    ed_sk_raw.fill(0);

    let mut ml_sk_raw: [u8; ml_dsa_65::SK_LEN] =
        decode_fixed_hex(&secret_key.ml_dsa_65_secret_key_hex, "ml_dsa_65_secret_key")?;
    let ml_sk = ml_dsa_65::PrivateKey::try_from_bytes(ml_sk_raw).map_err(|err| {
        ml_sk_raw.fill(0);
        ReleaseSigningError::InvalidKeyMaterial(format!("ML-DSA-65 secret key: {err}"))
    })?;
    ml_sk_raw.fill(0);

    let ed_message = build_ed25519_domain_message(normalized_context, &secret_key.key_id, payload);
    let ed_sig = ed_sk.sign(&ed_message, None);
    let ml_sig = ml_sk
        .try_sign(payload, normalized_context.as_bytes())
        .map_err(|err| ReleaseSigningError::CryptoFailure(format!("ML-DSA-65 sign: {err}")))?;

    Ok(HybridSignatureBundle {
        version: HYBRID_SIGNING_SCHEMA_VERSION,
        scheme: HYBRID_SIGNATURE_SCHEME.to_owned(),
        key_id: secret_key.key_id.clone(),
        context: normalized_context.to_owned(),
        payload_sha256_hex: sha256_hex(payload),
        ed25519_signature_hex: encode_hex(ed_sig.as_ref()),
        ml_dsa_65_signature_hex: encode_hex(&ml_sig),
    })
}

/// Verifies a hybrid signature bundle against a public key bundle and payload bytes.
///
/// Both `Ed25519` and `ML-DSA-65` verifiers are always executed without short-circuiting.
/// When `expected_context` is `Some`, the signature's `context` must match it exactly.
pub fn verify_release_payload(
    payload: &[u8],
    signature: &HybridSignatureBundle,
    public_key: &HybridPublicKeyBundle,
    expected_context: Option<&str>,
) -> Result<ReleaseSignatureVerification, ReleaseSigningError> {
    validate_public_key_bundle(public_key)?;

    if signature.version != HYBRID_SIGNING_SCHEMA_VERSION {
        return Err(ReleaseSigningError::UnsupportedVersion(signature.version));
    }
    if signature.scheme != HYBRID_SIGNATURE_SCHEME {
        return Err(ReleaseSigningError::UnsupportedScheme(
            signature.scheme.clone(),
        ));
    }

    let sig_context = validate_context(&signature.context)?;
    let expected_context_ok = match expected_context {
        Some(expected) => sig_context == validate_context(expected)?,
        None => true,
    };
    let key_id_ok = signature.key_id == public_key.key_id;
    let payload_hash_ok = signature
        .payload_sha256_hex
        .eq_ignore_ascii_case(&sha256_hex(payload));

    let ed25519_valid = verify_ed25519_component(payload, signature, public_key, sig_context);
    let ml_dsa_65_valid = verify_ml_dsa_component(payload, signature, public_key, sig_context);

    let mut failures = Vec::new();
    if !key_id_ok {
        failures.push(format!(
            "key_id mismatch (signature '{}', trusted '{}')",
            signature.key_id, public_key.key_id
        ));
    }
    if !expected_context_ok {
        failures.push(format!(
            "unexpected signature context '{}'",
            signature.context
        ));
    }
    if !payload_hash_ok {
        failures.push("payload SHA-256 digest mismatch".to_owned());
    }
    if !ed25519_valid {
        failures.push("Ed25519 signature invalid".to_owned());
    }
    if !ml_dsa_65_valid {
        failures.push("ML-DSA-65 signature invalid".to_owned());
    }

    let valid = failures.is_empty();
    let reason = if valid {
        None
    } else {
        Some(failures.join("; "))
    };

    Ok(ReleaseSignatureVerification {
        valid,
        scheme: HYBRID_SIGNATURE_SCHEME.to_owned(),
        key_id: signature.key_id.clone(),
        ed25519_valid,
        ml_dsa_65_valid,
        reason,
    })
}

/// Verifies serialized JSON signature and optional public key JSON against a release payload.
///
/// Uses `BUNDLED_RELEASE_PUBLIC_KEY_JSON` when `public_key_json` is `None`.
pub fn verify_release_payload_json(
    payload: &[u8],
    signature_json: &str,
    public_key_json: Option<&str>,
    expected_context: Option<&str>,
) -> Result<ReleaseSignatureVerification, ReleaseSigningError> {
    let public_raw = public_key_json.unwrap_or(BUNDLED_RELEASE_PUBLIC_KEY_JSON);
    let public_key: HybridPublicKeyBundle = serde_json::from_str(public_raw)?;
    let signature: HybridSignatureBundle = serde_json::from_str(signature_json)?;
    verify_release_payload(payload, &signature, &public_key, expected_context)
}

/// Ensures a public key bundle is active, versioned, and non-empty.
fn validate_public_key_bundle(
    public_key: &HybridPublicKeyBundle,
) -> Result<(), ReleaseSigningError> {
    if public_key.version != HYBRID_SIGNING_SCHEMA_VERSION {
        return Err(ReleaseSigningError::UnsupportedVersion(public_key.version));
    }
    if public_key.scheme != HYBRID_SIGNATURE_SCHEME {
        return Err(ReleaseSigningError::UnsupportedScheme(
            public_key.scheme.clone(),
        ));
    }
    if !public_key.configured
        || public_key.ed25519_public_key_hex.trim().is_empty()
        || public_key.ml_dsa_65_public_key_hex.trim().is_empty()
    {
        return Err(ReleaseSigningError::PublicKeyNotConfigured);
    }
    if public_key.key_id.trim().is_empty() {
        return Err(ReleaseSigningError::EmptyKeyId);
    }
    Ok(())
}

/// Evaluates the classical Ed25519 component and returns `false` on malformed or invalid input.
fn verify_ed25519_component(
    payload: &[u8],
    signature: &HybridSignatureBundle,
    public_key: &HybridPublicKeyBundle,
    context: &str,
) -> bool {
    let Ok(pk_bytes) = decode_hex(&public_key.ed25519_public_key_hex) else {
        return false;
    };
    let Ok(pk) = Ed25519PublicKey::from_slice(&pk_bytes) else {
        return false;
    };
    let Ok(sig_bytes) = decode_hex(&signature.ed25519_signature_hex) else {
        return false;
    };
    let Ok(sig) = Ed25519Signature::from_slice(&sig_bytes) else {
        return false;
    };
    let domain_message = build_ed25519_domain_message(context, &public_key.key_id, payload);
    pk.verify(&domain_message, &sig).is_ok()
}

/// Evaluates the post-quantum ML-DSA-65 component and returns `false` on malformed or invalid input.
fn verify_ml_dsa_component(
    payload: &[u8],
    signature: &HybridSignatureBundle,
    public_key: &HybridPublicKeyBundle,
    context: &str,
) -> bool {
    let Ok(pk_bytes) =
        decode_fixed_hex::<{ ml_dsa_65::PK_LEN }>(&public_key.ml_dsa_65_public_key_hex, "pk")
    else {
        return false;
    };
    let Ok(pk) = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes) else {
        return false;
    };
    let Ok(sig_bytes) =
        decode_fixed_hex::<{ ml_dsa_65::SIG_LEN }>(&signature.ml_dsa_65_signature_hex, "sig")
    else {
        return false;
    };
    pk.verify(payload, &sig_bytes, context.as_bytes())
}
