//! Path handling that never touches the filesystem.

use std::path::{Component, Path, PathBuf};

/// Resolves `.` and `..` components lexically without accessing the filesystem.
pub fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `..` removes a normal component but never climbs above the root.
    #[test]
    fn resolves_dot_segments_without_escaping_root() {
        let normalized = normalize_lexical(Path::new("/a/./b/../c"));
        assert_eq!(normalized, PathBuf::from("/a/c"));
        assert_eq!(normalize_lexical(Path::new("/../..")), PathBuf::from("/"));
        assert_eq!(normalize_lexical(Path::new("./a/b/..")), PathBuf::from("a"));
    }
}
