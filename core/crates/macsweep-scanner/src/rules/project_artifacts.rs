//! `ProjectBuildArtifactsRule` — rebuildable project build/dependency folders and merged git worktrees.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use jwalk::WalkDir;
use macsweep_domain::models::{Confidence, JunkCategory, JunkItem, ScanContext, ScanError};
use macsweep_domain::ports::JunkRule;
use macsweep_support::command::{CommandRunner, StdCommandRunner};
use macsweep_support::project_artifacts::{find_matching_manifest, is_repo_worktree_entry};

use crate::walker::{
    check_cancelled, is_cloud_sync_dir, is_permission_denied, is_protected_bundle,
    measure_candidates, modified_epoch_s, record_iter_error, walk_pool_parallelism, CandidateEntry,
};

/// Home-relative directories searched for developer project build artifacts.
const PROJECT_SCAN_ROOTS: &[&str] = &[
    "Desktop",
    "Documents",
    "Developer",
    "Projects",
    "dev",
    "workspace",
];

/// Maximum traversal depth below each project scan root.
const PROJECT_SCAN_MAX_DEPTH: usize = 8;

/// Age threshold (in seconds) past which an inactive build artifact directory is auto-selected.
const STALE_ARTIFACT_AGE_S: u64 = 30 * 86_400;

/// Discovers manifest-verified project build/dependency caches (`node_modules`, `target`, `.build`,
/// `.venv`, `Pods`, etc.) and clean, merged `.worktrees/*` git worktrees.
pub struct ProjectBuildArtifactsRule {
    runner: Arc<dyn CommandRunner>,
}

impl ProjectBuildArtifactsRule {
    /// Creates a rule using an explicit [`CommandRunner`] (injectable for unit testing git queries).
    pub fn with_runner(runner: Arc<dyn CommandRunner>) -> Self {
        Self { runner }
    }

    /// Evaluates whether `worktree_dir` has no uncommitted changes and its checked-out branch is
    /// already merged into the parent repository's active branch.
    fn is_clean_merged_worktree(&self, repo_root: &Path, worktree_dir: &Path) -> bool {
        let Some(wt_str) = worktree_dir.to_str() else {
            return false;
        };
        let Some(repo_str) = repo_root.to_str() else {
            return false;
        };

        let Ok(status_out) = self
            .runner
            .run("git", &["-C", wt_str, "status", "--porcelain"])
        else {
            return false;
        };
        if !status_out.success || !status_out.stdout.trim().is_empty() {
            return false;
        }

        let Ok(branch_out) = self
            .runner
            .run("git", &["-C", wt_str, "rev-parse", "--abbrev-ref", "HEAD"])
        else {
            return false;
        };
        let branch = branch_out.stdout.trim();
        if !branch_out.success || branch.is_empty() || branch == "HEAD" {
            return false;
        }

        let Ok(merged_out) = self
            .runner
            .run("git", &["-C", repo_str, "branch", "--merged"])
        else {
            return false;
        };
        if !merged_out.success {
            return false;
        }

        merged_out
            .stdout
            .lines()
            .any(|line| line.trim_start_matches(['*', '+', ' ']).trim() == branch)
    }

    /// Inspects immediate subdirectories of a repository's `.worktrees` directory.
    fn collect_worktrees(
        &self,
        worktrees_dir: &Path,
        ctx: &ScanContext,
        seen: &mut HashSet<PathBuf>,
        candidates: &mut Vec<CandidateEntry>,
    ) -> Result<(), ScanError> {
        let Some(repo_root) = worktrees_dir.parent() else {
            return Ok(());
        };
        let entries = match fs::read_dir(worktrees_dir) {
            Ok(entries) => entries,
            Err(err) => {
                if is_permission_denied(&err) {
                    ctx.record_permission_denied();
                }
                return Ok(());
            }
        };

        for entry_res in entries {
            check_cancelled(ctx)?;
            let entry = match entry_res {
                Ok(entry) => entry,
                Err(_) => continue,
            };
            let wt_path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&wt_path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                continue;
            }
            if is_repo_worktree_entry(&wt_path)
                && self.is_clean_merged_worktree(repo_root, &wt_path)
                && seen.insert(wt_path.clone())
            {
                let display_name = wt_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("worktree")
                    .to_owned();
                candidates.push(CandidateEntry {
                    path: wt_path,
                    display_name,
                    meta,
                    confidence: Confidence::High,
                    default_selected: false,
                });
            }
        }
        Ok(())
    }
}

impl Default for ProjectBuildArtifactsRule {
    /// Constructs a [`ProjectBuildArtifactsRule`] backed by [`StdCommandRunner`].
    fn default() -> Self {
        Self::with_runner(Arc::new(StdCommandRunner))
    }
}

impl JunkRule for ProjectBuildArtifactsRule {
    /// Returns the rule identifier (`"project_build_artifacts"`).
    fn id(&self) -> &'static str {
        "project_build_artifacts"
    }

    /// Returns [`JunkCategory::ProjectBuildArtifacts`].
    fn category(&self) -> JunkCategory {
        JunkCategory::ProjectBuildArtifacts
    }

    /// Returns priority `15`.
    fn priority(&self) -> u8 {
        15
    }

    /// Walks project roots with early `jwalk` pruning on matched build directories and `.worktrees`.
    fn scan(&self, ctx: &ScanContext) -> Result<Vec<JunkItem>, ScanError> {
        check_cancelled(ctx)?;

        let now_epoch_s = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut candidates = Vec::new();
        let mut seen = HashSet::new();
        let cancel_flag = ctx.cancel.clone();
        let home_dir = ctx.home_dir.clone();

        for rel in PROJECT_SCAN_ROOTS {
            check_cancelled(ctx)?;
            let root = ctx.home_dir.join(rel);
            let Ok(root_meta) = fs::symlink_metadata(&root) else {
                continue;
            };
            if root_meta.file_type().is_symlink()
                || !root_meta.is_dir()
                || is_cloud_sync_dir(&root, &ctx.home_dir)
            {
                continue;
            }

            let flag = cancel_flag.clone();
            let home = home_dir.clone();
            let walker = WalkDir::new(&root)
                .follow_links(false)
                .skip_hidden(false)
                .max_depth(PROJECT_SCAN_MAX_DEPTH)
                .parallelism(walk_pool_parallelism())
                .process_read_dir(move |_depth, _path, _state, children| {
                    if flag.load(std::sync::atomic::Ordering::Relaxed) {
                        children.clear();
                        return;
                    }
                    for child_res in children.iter_mut() {
                        let Ok(child) = child_res.as_mut() else {
                            continue;
                        };
                        if child.file_type().is_symlink() || !child.file_type().is_dir() {
                            continue;
                        }
                        let name = child.file_name().to_string_lossy();
                        let child_path = child.path();
                        if name == ".git"
                            || name == ".worktrees"
                            || is_protected_bundle(&name)
                            || is_cloud_sync_dir(&child_path, &home)
                        {
                            child.read_children = None;
                            continue;
                        }
                        if let Some(parent) = child_path.parent() {
                            if find_matching_manifest(&name, parent).is_some() {
                                child.read_children = None;
                            }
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
                if entry.depth() == 0
                    || entry.file_type().is_symlink()
                    || !entry.file_type().is_dir()
                {
                    continue;
                }

                let path = entry.path();
                let name = entry.file_name().to_string_lossy();
                if name == ".git"
                    || is_protected_bundle(&name)
                    || is_cloud_sync_dir(&path, &ctx.home_dir)
                {
                    continue;
                }

                if name == ".worktrees" {
                    self.collect_worktrees(&path, ctx, &mut seen, &mut candidates)?;
                    continue;
                }

                let Some(parent) = path.parent() else {
                    continue;
                };
                let Some(manifest_name) = find_matching_manifest(&name, parent) else {
                    continue;
                };

                if seen.insert(path.clone()) {
                    let Ok(meta) = entry.metadata() else {
                        continue;
                    };
                    let manifest_path = parent.join(manifest_name);
                    let default_selected = is_artifact_stale(&meta, &manifest_path, now_epoch_s);
                    let display_name = name.into_owned();
                    candidates.push(CandidateEntry {
                        path,
                        display_name,
                        meta,
                        confidence: Confidence::High,
                        default_selected,
                    });
                }
            }
        }

        measure_candidates(self.id(), candidates, ctx)
    }
}

/// Returns `true` when `max(artifact_mtime, manifest_mtime)` is strictly older than 30 days.
fn is_artifact_stale(artifact_meta: &fs::Metadata, manifest_path: &Path, now_epoch_s: u64) -> bool {
    let artifact_mtime = modified_epoch_s(artifact_meta).unwrap_or(0);
    let manifest_mtime = fs::symlink_metadata(manifest_path)
        .ok()
        .and_then(|meta| modified_epoch_s(&meta))
        .unwrap_or(0);

    let latest_mtime = artifact_mtime.max(manifest_mtime);
    latest_mtime > 0 && now_epoch_s.saturating_sub(latest_mtime) > STALE_ARTIFACT_AGE_S
}
