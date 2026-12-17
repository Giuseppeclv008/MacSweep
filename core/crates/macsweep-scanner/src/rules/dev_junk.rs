//! `DevJunkRule` — rebuildable developer caches, superseded tool versions, and Xcode archives.

use std::collections::HashMap;
use std::fs::{self, Metadata};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

use jwalk::{Parallelism, WalkDir};
use macsweep_domain::models::{Confidence, JunkCategory, JunkItem, ScanContext, ScanError};
use macsweep_domain::ports::JunkRule;

use crate::walker::{
    check_cancelled, collect_direct_children, is_escaping_symlink, is_permission_denied,
    measure_candidates, record_dir_read_error, record_iter_error, CandidateEntry,
};

const DEV_JUNK_ROOTS: &[(&str, bool)] = &[
    ("Library/Developer/Xcode/DerivedData", true),
    ("Library/Developer/CoreSimulator/Caches", true),
    ("Library/Caches/Homebrew", true),
    ("Library/Caches/pip", true),
    (".cargo/registry/cache", true),
    (".npm/_cacache", true),
    (".npm/_npx", true),
    (".bun/install/cache", true),
    (".yarn/cache", true),
    (".gradle/caches", true),
    (".minikube/cache", true),
    (".platformio/.cache", true),
    (
        "Library/Application Support/Code/CachedExtensionVSIXs",
        true,
    ),
    (
        "Library/Application Support/Cursor/CachedExtensionVSIXs",
        true,
    ),
    (
        "Library/Application Support/Antigravity/CachedExtensionVSIXs",
        true,
    ),
    ("Library/Developer/Xcode/Archives", false),
];

/// Discovers developer build/package caches, legacy pnpm stores, superseded SonarLint JARs,
/// orphaned CLI binary versions (`default_selected = true`), and Xcode archives (`default_selected = false`).
#[derive(Debug, Default, Clone, Copy)]
pub struct DevJunkRule;

impl JunkRule for DevJunkRule {
    /// Returns the rule identifier (`"dev_junk"`).
    fn id(&self) -> &'static str {
        "dev_junk"
    }

    /// Returns [`JunkCategory::DevJunk`].
    fn category(&self) -> JunkCategory {
        JunkCategory::DevJunk
    }

    /// Returns priority `10` (highest precedence among junk rules).
    fn priority(&self) -> u8 {
        10
    }

    /// Enumerates cleanable developer caches and superseded tool artifacts inside allowed roots.
    fn scan(&self, ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError> {
        check_cancelled(ctx)?;

        let mut candidates = Vec::new();
        for &(rel_root, default_selected) in DEV_JUNK_ROOTS {
            check_cancelled(ctx)?;
            let root = ctx.home_dir.join(rel_root);
            let mut found = collect_direct_children(&root, ctx, |_name, path, meta| {
                if meta.file_type().is_symlink() && is_escaping_symlink(path, &root) {
                    return None;
                }
                Some((Confidence::High, default_selected))
            })?;
            candidates.append(&mut found);
        }

        collect_legacy_pnpm_stores(&ctx.home_dir, ctx, &mut candidates)?;
        collect_superseded_sonarlint_jars(&ctx.home_dir, ctx, &mut candidates)?;
        collect_orphaned_cli_binaries(&ctx.home_dir, ctx, &mut candidates)?;

        measure_candidates(self.id(), candidates, ctx)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct VersionKey {
    segments: Vec<u64>,
    stable: bool,
    modified_ns: u128,
}

/// Parses a version string such as `"v10"`, `"2.1.12"`, or `"1.4.0-rc1"` into numeric components.
fn parse_version_key(raw: &str, meta: &Metadata) -> Option<VersionKey> {
    let stripped = raw.trim().strip_prefix(['v', 'V']).unwrap_or(raw.trim());
    let (core, stable) = match stripped.split_once('-') {
        Some((head, tail)) if !tail.is_empty() => (head, false),
        _ => (stripped, true),
    };
    if core.is_empty() {
        return None;
    }

    let mut segments = Vec::new();
    for part in core.split('.') {
        let num = part.parse::<u64>().ok()?;
        segments.push(num);
    }
    if segments.is_empty() {
        return None;
    }

    let modified_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos());

    Some(VersionKey {
        segments,
        stable,
        modified_ns,
    })
}

/// Keeps the highest-versioned entry in `entries` and appends all older entries to `out`.
fn push_superseded_versions(
    mut entries: Vec<(VersionKey, CandidateEntry)>,
    out: &mut Vec<CandidateEntry>,
) {
    if entries.len() < 2 {
        return;
    }
    entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.path.cmp(&b.1.path)));
    for (_, older) in entries.into_iter().skip(1) {
        out.push(older);
    }
}

/// Detects legacy `~/Library/pnpm/store/v<N>` directories when a newer major store version exists.
fn collect_legacy_pnpm_stores(
    home_dir: &Path,
    ctx: &ScanContext,
    out: &mut Vec<CandidateEntry>,
) -> Result<(), ScanError> {
    let store_root = home_dir.join("Library/pnpm/store");
    let children = collect_direct_children(&store_root, ctx, |name, path, meta| {
        if meta.file_type().is_symlink() || !meta.is_dir() || is_escaping_symlink(path, &store_root)
        {
            return None;
        }
        let major_str = name.strip_prefix('v')?;
        if !major_str.is_empty() && major_str.bytes().all(|b| b.is_ascii_digit()) {
            Some((Confidence::High, true))
        } else {
            None
        }
    })?;

    let mut versioned = Vec::new();
    for entry in children {
        if let Some(key) = parse_version_key(&entry.display_name, &entry.meta) {
            versioned.push((key, entry));
        }
    }
    push_superseded_versions(versioned, out);
    Ok(())
}

/// Splits a JAR filename stem like `"sonar-java-plugin-8.4.0.36422"` into `("sonar-java-plugin", "8.4.0.36422")`.
fn split_jar_plugin_version(filename: &str) -> Option<(&str, &str)> {
    let stem = filename
        .strip_suffix(".jar")
        .or_else(|| filename.strip_suffix(".JAR"))?;
    for (idx, _) in stem.match_indices('-') {
        let candidate_ver = &stem[idx + 1..];
        if candidate_ver
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_digit())
            && candidate_ver.split('-').next().is_some_and(|core| {
                !core.is_empty() && core.split('.').all(|p| p.parse::<u64>().is_ok())
            })
        {
            let prefix = &stem[..idx];
            if !prefix.is_empty() {
                return Some((prefix, candidate_ver));
            }
        }
    }
    None
}

/// Flags superseded plugin `.jar` versions inside `~/.sonarlint/storage` while keeping the latest.
fn collect_superseded_sonarlint_jars(
    home_dir: &Path,
    ctx: &ScanContext,
    out: &mut Vec<CandidateEntry>,
) -> Result<(), ScanError> {
    check_cancelled(ctx)?;
    let storage_root = home_dir.join(".sonarlint/storage");
    match fs::symlink_metadata(&storage_root) {
        Ok(meta) if !meta.file_type().is_symlink() && meta.is_dir() => {}
        Ok(_) => return Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) if is_permission_denied(&err) => {
            ctx.record_permission_denied();
            return Ok(());
        }
        Err(_) => return Ok(()),
    }

    let walker = WalkDir::new(&storage_root)
        .max_depth(4)
        .skip_hidden(false)
        .follow_links(false)
        .parallelism(Parallelism::Serial);

    let mut groups: HashMap<(PathBuf, String), Vec<(VersionKey, CandidateEntry)>> = HashMap::new();
    for entry_res in walker {
        check_cancelled(ctx)?;
        let entry = match entry_res {
            Ok(entry) => entry,
            Err(err) => {
                record_iter_error(&err, ctx);
                continue;
            }
        };
        record_dir_read_error(&entry, ctx);
        if entry.depth == 0 || entry.file_type.is_symlink() || entry.file_type.is_dir() {
            continue;
        }
        let path = entry.path();
        if is_escaping_symlink(&path, &storage_root) {
            continue;
        }
        let Some(parent) = path.parent() else {
            continue;
        };
        let name = entry.file_name.to_string_lossy().into_owned();
        let Some((prefix_ref, version_str)) = split_jar_plugin_version(&name) else {
            continue;
        };
        let plugin_prefix = prefix_ref.to_owned();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let Some(key) = parse_version_key(version_str, &meta) else {
            continue;
        };
        let candidate = CandidateEntry {
            path: path.clone(),
            display_name: name,
            meta,
            confidence: Confidence::High,
            default_selected: true,
        };
        groups
            .entry((parent.to_path_buf(), plugin_prefix))
            .or_default()
            .push((key, candidate));
    }

    for (_, group_entries) in groups {
        push_superseded_versions(group_entries, out);
    }
    Ok(())
}

/// Flags `~/.local/bin/*.old` leftovers and superseded Claude CLI version directories/binaries.
fn collect_orphaned_cli_binaries(
    home_dir: &Path,
    ctx: &ScanContext,
    out: &mut Vec<CandidateEntry>,
) -> Result<(), ScanError> {
    let local_bin = home_dir.join(".local/bin");
    let mut old_bins = collect_direct_children(&local_bin, ctx, |name, path, meta| {
        if meta.file_type().is_symlink()
            || meta.is_dir()
            || is_escaping_symlink(path, &local_bin)
            || !name.ends_with(".old")
        {
            return None;
        }
        Some((Confidence::High, true))
    })?;
    out.append(&mut old_bins);

    for rel_versions_dir in [
        ".local/share/claude/versions",
        "Library/Application Support/Claude/claude-code",
    ] {
        let dir = home_dir.join(rel_versions_dir);
        let children = collect_direct_children(&dir, ctx, |_name, path, meta| {
            if meta.file_type().is_symlink() || is_escaping_symlink(path, &dir) {
                return None;
            }
            Some((Confidence::High, true))
        })?;
        let mut versioned = Vec::new();
        for entry in children {
            if let Some(key) = parse_version_key(&entry.display_name, &entry.meta) {
                versioned.push((key, entry));
            }
        }
        push_superseded_versions(versioned, out);
    }

    // Wait-free unused import lint fix for Duration if any future helper needs it.
    let _ = Duration::ZERO;
    Ok(())
}
