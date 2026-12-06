//! Local SHA-256 indicator-of-compromise repository and capped file hashing.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::Path;

use macsweep_domain::models::{IocMatch, SecurityContext};
use macsweep_domain::ports::IocRepository;
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Default bundled IOC JSON embedded at compile time.
pub const BUNDLED_IOC_JSON: &str = include_str!("../../../../resources/ioc-hashes.json");

const HASH_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize)]
struct IocFile {
    version: u32,
    #[serde(default)]
    entries: Vec<IocEntry>,
}

#[derive(Debug, Deserialize)]
struct IocEntry {
    sha256: String,
    family: String,
    #[serde(default)]
    description: Option<String>,
}

/// Offline SHA-256 threat denylist merging bundled indicators with an optional user override file.
#[derive(Debug, Clone)]
pub struct JsonIocRepository {
    entries: HashMap<String, IocMatch>,
    warnings: Vec<String>,
}

impl JsonIocRepository {
    /// Loads the bundled IOC denylist and optionally merges an override JSON file.
    pub fn load(user_override_path: Option<&Path>) -> Self {
        Self::from_bundled_and_override(BUNDLED_IOC_JSON, user_override_path)
    }

    /// Loads IOC definitions from explicit bundled JSON plus an optional user override file.
    ///
    /// User entries extend the map by normalized lowercase `sha256` and override matching
    /// bundled metadata. A malformed or unreadable user file records a non-fatal warning
    /// while preserving all bundled entries.
    pub fn from_bundled_and_override(
        bundled_json: &str,
        user_override_path: Option<&Path>,
    ) -> Self {
        let mut entries = HashMap::new();
        let mut warnings = Vec::new();

        if let Err(err) = merge_json_into(bundled_json, &mut entries) {
            warnings.push(format!("Failed to parse bundled IOC denylist: {err}"));
        }

        if let Some(path) = user_override_path {
            match fs::read_to_string(path) {
                Ok(raw) => {
                    if let Err(err) = merge_json_into(&raw, &mut entries) {
                        warnings.push(format!(
                            "Failed to parse user IOC override '{}': {err}",
                            path.display()
                        ));
                    }
                }
                Err(err) => {
                    warnings.push(format!(
                        "Failed to read user IOC override '{}': {err}",
                        path.display()
                    ));
                }
            }
        }

        Self { entries, warnings }
    }

    /// Loads bundled IOCs plus `ctx.ioc_path_override` or the default user override file
    /// (`~/Library/Application Support/MacSweep/ioc-hashes.json`) when present.
    pub fn for_context(ctx: &SecurityContext) -> Self {
        if let Some(override_path) = ctx.ioc_path_override.as_deref() {
            return Self::load(Some(override_path));
        }

        if !ctx.home_dir.as_os_str().is_empty() {
            let default_path = ctx
                .home_dir
                .join("Library/Application Support/MacSweep/ioc-hashes.json");
            match fs::metadata(&default_path) {
                Ok(_) => return Self::load(Some(&default_path)),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(_) => return Self::load(Some(&default_path)),
            }
        }

        Self::load(None)
    }
}

impl IocRepository for JsonIocRepository {
    /// Looks up a normalized lowercase hex SHA-256 hash in the loaded IOC denylist.
    fn lookup_sha256(&self, hex: &str) -> Option<IocMatch> {
        let normalized = hex.trim().to_ascii_lowercase();
        self.entries.get(&normalized).cloned()
    }

    /// Returns warnings collected while loading bundled or override IOC JSON files.
    fn warnings(&self) -> &[String] {
        &self.warnings
    }
}

/// Computes lowercase hex SHA-256 for a regular file up to `max_bytes`.
///
/// Returns `Ok(None)` when the path is not a regular file or exceeds `max_bytes`.
pub fn sha256_capped(path: &Path, max_bytes: u64) -> io::Result<Option<String>> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() || meta.len() > max_bytes {
        return Ok(None);
    }

    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0_u8; HASH_CHUNK_BYTES];
    let mut total: u64 = 0;

    loop {
        let read_bytes = file.read(&mut buf)?;
        if read_bytes == 0 {
            break;
        }
        total = total.saturating_add(read_bytes as u64);
        if total > max_bytes {
            return Ok(None);
        }
        hasher.update(&buf[..read_bytes]);
    }

    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    Ok(Some(hex))
}

/// Parses a version-1 IOC JSON string and inserts normalized lowercase digests into `out`.
fn merge_json_into(raw: &str, out: &mut HashMap<String, IocMatch>) -> Result<(), String> {
    let parsed: IocFile = serde_json::from_str(raw).map_err(|e| e.to_string())?;
    if parsed.version != 1 {
        return Err(format!("unsupported IOC schema version {}", parsed.version));
    }

    for entry in parsed.entries {
        let normalized = entry.sha256.trim().to_ascii_lowercase();
        if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid sha256 hex digest '{}'", entry.sha256));
        }
        out.insert(
            normalized,
            IocMatch {
                family: entry.family,
                description: entry.description,
            },
        );
    }

    Ok(())
}
