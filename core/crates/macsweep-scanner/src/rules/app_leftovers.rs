//! `AppLeftoversRule` — orphaned application support/preference artifacts.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use jwalk::{Parallelism, WalkDir};
use macsweep_domain::models::{Confidence, JunkCategory, JunkItem, ScanContext, ScanError};
use macsweep_domain::ports::JunkRule;
use plist::Value;

use crate::walker::{
    check_cancelled, collect_direct_children, is_escaping_symlink, is_macsweep_entry,
    is_permission_denied, measure_candidates, record_dir_read_error, record_iter_error,
};

const MIN_LEFTOVER_AGE: Duration = Duration::from_secs(7 * 86_400);

const APP_LEFTOVER_ROOTS: &[&str] = &[
    "Library/Application Support",
    "Library/Preferences",
    "Library/Containers",
    "Library/Saved Application State",
    "Library/HTTPStorages",
    "Library/WebKit",
];

const SYSTEM_EXCLUDED_EXACT: &[&str] = &[
    "AddressBook",
    "ByHost",
    ".GlobalPreferences.plist",
    "Apple",
    "AppStore",
    "CallHistoryDB",
    "CallHistoryTransactions",
    "CloudDocs",
    "CrashReporter",
    "Dock",
    "Finder",
    "iCloud",
    "Knowledge",
    "MobileSync",
    "Spotlight",
    "SyncServices",
];

const NON_BUNDLE_EXTENSIONS: &[&str] = &[
    "zip", "gz", "tar", "dmg", "pkg", "iso", "log", "txt", "md", "json", "yaml", "yml", "xml",
    "sql", "sqlite", "db", "bin", "dat", "bak", "tmp", "pdf", "png", "jpg", "jpeg", "mp4", "mov",
];

/// Discovers orphaned application data across `~/Library/{Application Support, Preferences,
/// Containers, Saved Application State, HTTPStorages, WebKit}` (explicitly excluding
/// `~/Library/Caches`), skipping Apple, installed-app, active LaunchAgent, and `< 7d` items.
#[derive(Debug, Default, Clone, Copy)]
pub struct AppLeftoversRule;

impl JunkRule for AppLeftoversRule {
    /// Returns the rule identifier (`"app_leftovers"`).
    fn id(&self) -> &'static str {
        "app_leftovers"
    }

    /// Returns [`JunkCategory::AppLeftovers`].
    fn category(&self) -> JunkCategory {
        JunkCategory::AppLeftovers
    }

    /// Returns priority `40`.
    fn priority(&self) -> u8 {
        40
    }

    /// Scans user Library support/preference folders for orphaned app remnants older than 7 days.
    fn scan(&self, ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError> {
        check_cancelled(ctx)?;

        let mut owned = InstalledOwners::default();
        collect_installed_apps(&ctx.application_dirs, ctx, &mut owned)?;
        collect_active_launch_agents(&ctx.home_dir.join("Library/LaunchAgents"), ctx, &mut owned)?;

        let now = SystemTime::now();
        let mut candidates = Vec::new();

        for rel_root in APP_LEFTOVER_ROOTS {
            check_cancelled(ctx)?;
            let root = ctx.home_dir.join(rel_root);
            let mut found = collect_direct_children(&root, ctx, |name, path, meta| {
                if is_excluded_entry(name, path, &root, meta, now) {
                    return None;
                }

                let stem = strip_leftover_suffix(name);
                if owned.matches(stem) {
                    return None;
                }

                if is_reverse_dns_bundle_id(stem) {
                    Some((Confidence::High, true))
                } else {
                    Some((Confidence::Ambiguous, false))
                }
            })?;
            candidates.append(&mut found);
        }

        measure_candidates(self.id(), candidates, ctx)
    }
}

#[derive(Default)]
pub(crate) struct InstalledOwners {
    bundle_ids: HashSet<String>,
    normalized_names: HashSet<String>,
}

impl InstalledOwners {
    /// Records a lowercased bundle identifier owned by an installed app or LaunchAgent.
    fn add_bundle_id(&mut self, id: &str) {
        let lower = id.trim().to_ascii_lowercase();
        if !lower.is_empty() {
            self.bundle_ids.insert(lower);
        }
    }

    /// Records a normalized alphanumeric application name owned by an installed app.
    fn add_name(&mut self, name: &str) {
        let norm = normalize_app_name(name);
        if !norm.is_empty() {
            self.normalized_names.insert(norm);
        }
    }

    /// Returns `true` when `id` exactly matches any installed app bundle identifier.
    pub(crate) fn contains_bundle_id(&self, id: &str) -> bool {
        self.bundle_ids.contains(&id.trim().to_ascii_lowercase())
    }

    /// Returns `true` when `stem` matches any known installed app bundle ID or normalized name.
    pub(crate) fn matches(&self, stem: &str) -> bool {
        let lower = stem.to_ascii_lowercase();
        let ungrouped = lower.strip_prefix("group.").unwrap_or(lower.as_str());

        if self.bundle_ids.contains(&lower) || self.bundle_ids.contains(ungrouped) {
            return true;
        }

        if self.bundle_ids.iter().any(|id| {
            lower.starts_with(&format!("{id}."))
                || lower.ends_with(&format!(".{id}"))
                || ungrouped.starts_with(&format!("{id}."))
                || ungrouped.ends_with(&format!(".{id}"))
        }) {
            return true;
        }

        let norm = normalize_app_name(stem);
        !norm.is_empty() && self.normalized_names.contains(&norm)
    }

    /// Returns `true` when an installer filename stem matches an installed app name after
    /// stripping trailing version, architecture, or build suffixes.
    pub(crate) fn matches_installer_stem(&self, stem: &str) -> bool {
        if self.matches(stem) {
            return true;
        }
        let base = strip_installer_version_suffix(stem);
        normalize_app_name(base).len() >= 3 && self.matches(base)
    }
}

/// Discovers installed `.app` bundles under `application_dirs` and indexes their bundle IDs and names.
pub(crate) fn collect_installed_apps(
    application_dirs: &[std::path::PathBuf],
    ctx: &ScanContext,
    owners: &mut InstalledOwners,
) -> Result<(), ScanError> {
    for app_dir in application_dirs {
        check_cancelled(ctx)?;
        match fs::symlink_metadata(app_dir) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) if is_permission_denied(&err) => {
                ctx.record_permission_denied();
                continue;
            }
            Err(_) => continue,
        }

        let cancel = Arc::clone(&ctx.cancel);
        let walker = WalkDir::new(app_dir)
            .max_depth(3)
            .skip_hidden(false)
            .follow_links(false)
            .parallelism(Parallelism::Serial)
            .process_read_dir(move |_depth, _path, _state, children| {
                if cancel.load(Ordering::Relaxed) {
                    children.clear();
                    return;
                }
                for child in children.iter_mut().flatten() {
                    let is_app_bundle = child
                        .file_name
                        .to_str()
                        .is_some_and(|n| n.ends_with(".app"));
                    if is_app_bundle {
                        // Do not recurse into Frameworks/Helpers inside .app bundles.
                        child.read_children = None;
                    }
                }
            });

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
            if entry.depth == 0 {
                continue;
            }
            let path = entry.path();
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !file_name.ends_with(".app") {
                continue;
            }

            if let Some(stem) = file_name.strip_suffix(".app") {
                owners.add_name(stem);
            }

            let info_plist = path.join("Contents/Info.plist");
            match Value::from_file(&info_plist) {
                Ok(Value::Dictionary(dict)) => {
                    if let Some(id) = dict.get("CFBundleIdentifier").and_then(Value::as_string) {
                        owners.add_bundle_id(id);
                    }
                    if let Some(name) = dict.get("CFBundleName").and_then(Value::as_string) {
                        owners.add_name(name);
                    }
                    if let Some(display) =
                        dict.get("CFBundleDisplayName").and_then(Value::as_string)
                    {
                        owners.add_name(display);
                    }
                }
                Ok(_) => {}
                Err(err) => {
                    if err.as_io().is_some_and(is_permission_denied) {
                        ctx.record_permission_denied();
                    }
                }
            }
        }
    }

    Ok(())
}

/// Indexes bundle IDs from active user LaunchAgent plists so their data is not flagged as leftover.
fn collect_active_launch_agents(
    launch_agents_dir: &Path,
    ctx: &ScanContext,
    owners: &mut InstalledOwners,
) -> Result<(), ScanError> {
    check_cancelled(ctx)?;
    let entries = match fs::read_dir(launch_agents_dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) if is_permission_denied(&err) => {
            ctx.record_permission_denied();
            return Ok(());
        }
        Err(_) => return Ok(()),
    };

    for entry_res in entries {
        check_cancelled(ctx)?;
        let Ok(entry) = entry_res else {
            continue;
        };
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("plist") {
            continue;
        }
        if let Ok(Value::Dictionary(dict)) = Value::from_file(&path) {
            if let Some(label) = dict.get("Label").and_then(Value::as_string) {
                owners.add_bundle_id(label);
            }
            match dict.get("AssociatedBundleIdentifiers") {
                Some(Value::String(id)) => owners.add_bundle_id(id),
                Some(Value::Array(items)) => {
                    for item in items {
                        if let Some(id) = item.as_string() {
                            owners.add_bundle_id(id);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Ok(())
}

/// Returns `true` if `path` belongs to MacSweep/Apple, escapes `root`, or was modified under 7 days ago.
fn is_excluded_entry(
    name: &str,
    path: &Path,
    root: &Path,
    meta: &fs::Metadata,
    now: SystemTime,
) -> bool {
    if is_macsweep_entry(name) || is_apple_or_system_entry(name) {
        return true;
    }

    if meta.file_type().is_symlink() && is_escaping_symlink(path, root) {
        return true;
    }

    let Ok(modified) = meta.modified() else {
        return true;
    };
    match now.duration_since(modified) {
        Ok(age) => age < MIN_LEFTOVER_AGE,
        Err(_) => true,
    }
}

/// Returns `true` when `name` matches Apple/macOS system bundle prefixes or known system data folders.
fn is_apple_or_system_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("com.apple.")
        || lower.starts_with("group.com.apple.")
        || lower.starts_with("system.")
        || lower.starts_with("apple.")
    {
        return true;
    }
    SYSTEM_EXCLUDED_EXACT
        .iter()
        .any(|excluded| excluded.eq_ignore_ascii_case(name))
}

/// Strips `.savedState`, `.plist`, `.binarycookies`, and `.LSSharedFileList` suffixes for owner matching.
fn strip_leftover_suffix(name: &str) -> &str {
    let mut stem = name;
    for suffix in [".savedState", ".plist", ".binarycookies"] {
        if stem.len() > suffix.len()
            && stem[stem.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
        {
            stem = &stem[..stem.len() - suffix.len()];
            break;
        }
    }
    let ls_suffix = ".LSSharedFileList";
    if stem.len() > ls_suffix.len()
        && stem[stem.len() - ls_suffix.len()..].eq_ignore_ascii_case(ls_suffix)
    {
        stem = &stem[..stem.len() - ls_suffix.len()];
    }
    stem
}

/// Normalizes an application name to lowercase ASCII alphanumeric characters.
fn normalize_app_name(raw: &str) -> String {
    raw.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Returns `true` when `stem` looks like a 3+ label reverse-DNS bundle identifier rather than a plain file.
fn is_reverse_dns_bundle_id(stem: &str) -> bool {
    let parts: Vec<&str> = stem.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    if parts[0].len() < 2 || !parts[0].chars().all(|c| c.is_ascii_alphabetic()) {
        return false;
    }
    if !parts.iter().all(|part| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    }) {
        return false;
    }

    let last_lower = parts.last().unwrap().to_ascii_lowercase();
    !NON_BUNDLE_EXTENSIONS.contains(&last_lower.as_str())
}

/// Strips trailing version numbers, architecture tags, and platform suffixes from an installer stem.
fn strip_installer_version_suffix(stem: &str) -> &str {
    const TAGS: &[&str] = &[
        "arm64",
        "aarch64",
        "x86_64",
        "x64",
        "amd64",
        "intel",
        "silicon",
        "universal",
        "universal2",
        "mac",
        "macos",
        "osx",
        "darwin",
        "installer",
        "setup",
        "signed",
        "notarized",
        "release",
        "stable",
        "beta",
    ];

    let mut current = stem.trim();
    while let Some(idx) = current.rfind(['-', '_', ' ', '.']) {
        let sep = current.as_bytes()[idx];
        let token = &current[idx + 1..];
        let lower = token.to_ascii_lowercase();

        let is_version_token = if let Some(rest) = lower.strip_prefix('v') {
            !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        } else {
            !lower.is_empty() && lower.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        };

        let is_known_tag = sep != b'.' && TAGS.contains(&lower.as_str());
        if (is_version_token || is_known_tag) && idx > 0 {
            current = current[..idx].trim_end_matches(['-', '_', ' ', '.']);
        } else {
            break;
        }
    }
    current
}
