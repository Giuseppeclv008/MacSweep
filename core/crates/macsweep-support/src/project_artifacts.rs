//! Shared project build artifact manifest verification helpers.

use std::path::Path;

/// Mapping from a build/dependency directory name to acceptable sibling manifest filenames.
struct ArtifactManifestSpec {
    dir_name: &'static str,
    manifests: &'static [&'static str],
}

const ARTIFACT_SPECS: &[ArtifactManifestSpec] = &[
    ArtifactManifestSpec {
        dir_name: "node_modules",
        manifests: &["package.json"],
    },
    ArtifactManifestSpec {
        dir_name: ".next",
        manifests: &["package.json"],
    },
    ArtifactManifestSpec {
        dir_name: ".nuxt",
        manifests: &["package.json"],
    },
    ArtifactManifestSpec {
        dir_name: ".svelte-kit",
        manifests: &["package.json"],
    },
    ArtifactManifestSpec {
        dir_name: ".turbo",
        manifests: &["package.json"],
    },
    ArtifactManifestSpec {
        dir_name: ".vite",
        manifests: &["package.json"],
    },
    ArtifactManifestSpec {
        dir_name: ".parcel-cache",
        manifests: &["package.json"],
    },
    ArtifactManifestSpec {
        dir_name: "target",
        manifests: &["Cargo.toml", "pom.xml"],
    },
    ArtifactManifestSpec {
        dir_name: ".build",
        manifests: &["Package.swift"],
    },
    ArtifactManifestSpec {
        dir_name: "build",
        manifests: &["build.gradle", "build.gradle.kts", "CMakeLists.txt"],
    },
    ArtifactManifestSpec {
        dir_name: ".gradle",
        manifests: &["build.gradle", "build.gradle.kts", "CMakeLists.txt"],
    },
    ArtifactManifestSpec {
        dir_name: ".venv",
        manifests: &["pyproject.toml", "requirements.txt"],
    },
    ArtifactManifestSpec {
        dir_name: "venv",
        manifests: &["pyproject.toml", "requirements.txt"],
    },
    ArtifactManifestSpec {
        dir_name: "__pycache__",
        manifests: &["pyproject.toml", "requirements.txt"],
    },
    ArtifactManifestSpec {
        dir_name: "Pods",
        manifests: &["Podfile"],
    },
];

/// Returns the matching sibling manifest path inside `parent` when `dir_name` is a known
/// rebuildable build artifact folder and its paired manifest exists on disk.
pub fn find_matching_manifest(dir_name: &str, parent: &Path) -> Option<&'static str> {
    let spec = ARTIFACT_SPECS
        .iter()
        .find(|spec| spec.dir_name == dir_name)?;
    spec.manifests
        .iter()
        .copied()
        .find(|manifest| parent.join(manifest).is_file())
}

/// Returns `true` when `dir_name` is a known build/dependency artifact paired with a sibling manifest in `parent`.
pub fn has_matching_artifact_manifest(dir_name: &str, parent: &Path) -> bool {
    find_matching_manifest(dir_name, parent).is_some()
}

/// Returns `true` when `candidate` is an immediate child directory of a repo `.worktrees` directory
/// whose enclosing repository contains a `.git` entry.
pub fn is_repo_worktree_entry(candidate: &Path) -> bool {
    let Some(worktrees_dir) = candidate.parent() else {
        return false;
    };
    if worktrees_dir.file_name().and_then(|n| n.to_str()) != Some(".worktrees") {
        return false;
    }
    worktrees_dir
        .parent()
        .is_some_and(|repo_root| repo_root.join(".git").exists())
}
