#!/usr/bin/env python3
"""Semantic version resolver for MacSweep automated releases."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import unittest

SEMVER_TAG_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
EXPLICIT_VERSION_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")
BREAKING_SUBJECT_RE = re.compile(r"^[a-z]+(?:\([^)]+\))?!:")
FEAT_SUBJECT_RE = re.compile(r"^feat(?:\([^)]+\))?:")
ZERO_SHA = "0" * 40


def parse_semver(tag: str) -> tuple[int, int, int] | None:
    """Parse a strict `vMAJOR.MINOR.PATCH` tag string into a numeric tuple."""
    match = SEMVER_TAG_RE.match(tag.strip())
    if not match:
        return None
    return int(match.group(1)), int(match.group(2)), int(match.group(3))


def normalize_explicit_version(raw: str) -> tuple[str, str]:
    """Validate an explicit version string and return `(vX.Y.Z, X.Y.Z)`."""
    match = EXPLICIT_VERSION_RE.match(raw.strip())
    if not match:
        raise ValueError(f"Invalid version '{raw}': expected vX.Y.Z or X.Y.Z")
    version = f"{int(match.group(1))}.{int(match.group(2))}.{int(match.group(3))}"
    return f"v{version}", version


def find_latest_semver_tag(tags: list[str]) -> tuple[str | None, tuple[int, int, int]]:
    """Return the highest numeric semver tag or `(None, (0, 0, 0))` if none exist."""
    best_tag: str | None = None
    best_tuple: tuple[int, int, int] = (0, 0, 0)
    for tag in tags:
        parsed = parse_semver(tag)
        if parsed is not None and (best_tag is None or parsed > best_tuple):
            best_tag = tag.strip()
            best_tuple = parsed
    return best_tag, best_tuple


def detect_bump(commit_messages: list[str]) -> str:
    """Inspect Conventional Commit messages to determine `major`, `minor`, or `patch` bump."""
    saw_minor = False
    for message in commit_messages:
        lines = message.splitlines()
        if not lines:
            continue
        subject = lines[0].strip()
        if BREAKING_SUBJECT_RE.match(subject) or any(
            line.startswith("BREAKING CHANGE:") or line.startswith("BREAKING-CHANGE:")
            for line in lines[1:]
        ):
            return "major"
        if FEAT_SUBJECT_RE.match(subject):
            saw_minor = True
    return "minor" if saw_minor else "patch"


def compute_next_version(current: tuple[int, int, int], bump: str) -> tuple[str, str]:
    """Compute the next `(tag, version)` pair from `current` and `bump`."""
    major, minor, patch = current
    if bump == "major":
        next_tuple = (major + 1, 0, 0)
    elif bump == "minor":
        next_tuple = (major, minor + 1, 0)
    elif bump == "patch":
        next_tuple = (major, minor, patch + 1)
    else:
        raise ValueError(f"Unsupported bump type: {bump}")
    version = f"{next_tuple[0]}.{next_tuple[1]}.{next_tuple[2]}"
    return f"v{version}", version


def is_documentation_path(path: str) -> bool:
    """Return True if `path` refers strictly to documentation, legal, or template files."""
    normalized = path.strip().replace("\\", "/").lower()
    while normalized.startswith("./"):
        normalized = normalized[2:]
    normalized = normalized.lstrip("/")
    if not normalized:
        return False
    if normalized.startswith("docs/") or normalized.startswith(".github/issue_template/"):
        return True
    if normalized.endswith((".md", ".mdx", ".rst")):
        return True
    if (
        normalized == "license"
        or normalized.startswith("license.")
        or normalized.startswith("license-")
        or normalized == "notice"
        or normalized.startswith("notice.")
        or normalized == ".github/pull_request_template"
        or normalized.startswith(".github/pull_request_template.")
    ):
        return True
    return False


def has_non_doc_changes(changed_files: list[str]) -> bool:
    """Return True if at least one non-empty path in `changed_files` modifies non-doc content."""
    return any(not is_documentation_path(path) for path in changed_files if path.strip())


def resolve_release(
    ref_type: str,
    ref_name: str,
    explicit_version: str,
    head_tags: list[str],
    all_tags: list[str],
    commits: list[str],
    changed_files: list[str] | None = None,
) -> dict[str, str]:
    """Resolve whether to release and which `(tag, version, bump)` metadata to use."""
    clean_ref_type = ref_type.strip()
    clean_ref_name = ref_name.strip()
    clean_explicit = explicit_version.strip()

    if clean_ref_type == "tag":
        parsed = parse_semver(clean_ref_name)
        if parsed is None:
            raise ValueError(f"Tag ref '{clean_ref_name}' does not match vMAJOR.MINOR.PATCH")
        version = f"{parsed[0]}.{parsed[1]}.{parsed[2]}"
        return {
            "should_release": "true",
            "tag": clean_ref_name,
            "version": version,
            "previous_tag": "",
            "bump": "tag",
        }

    if clean_explicit:
        tag, version = normalize_explicit_version(clean_explicit)
        if tag in {t.strip() for t in all_tags}:
            raise ValueError(f"Version tag '{tag}' already exists")
        return {
            "should_release": "true",
            "tag": tag,
            "version": version,
            "previous_tag": "",
            "bump": "manual",
        }

    head_semver_tag, head_tuple = find_latest_semver_tag(head_tags)
    if head_semver_tag is not None:
        version = f"{head_tuple[0]}.{head_tuple[1]}.{head_tuple[2]}"
        return {
            "should_release": "false",
            "tag": head_semver_tag,
            "version": version,
            "previous_tag": head_semver_tag,
            "bump": "none",
        }

    prev_tag, current_tuple = find_latest_semver_tag(all_tags)
    if (
        changed_files is not None
        and any(path.strip() for path in changed_files)
        and not has_non_doc_changes(changed_files)
    ):
        version = f"{current_tuple[0]}.{current_tuple[1]}.{current_tuple[2]}"
        return {
            "should_release": "false",
            "tag": prev_tag or "",
            "version": version,
            "previous_tag": prev_tag or "",
            "bump": "docs-only",
        }

    bump = detect_bump(commits)
    next_tag, next_version = compute_next_version(current_tuple, bump)
    return {
        "should_release": "true",
        "tag": next_tag,
        "version": next_version,
        "previous_tag": prev_tag or "",
        "bump": bump,
    }


def git_lines(args: list[str]) -> list[str]:
    """Run a read-only git command and return stripped non-empty output lines."""
    proc = subprocess.run(
        ["git", *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def git_commit_exists(rev: str) -> bool:
    """Return True if `rev` resolves to a valid commit object in the local repository."""
    proc = subprocess.run(
        ["git", "cat-file", "-e", f"{rev}^{{commit}}"],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    return proc.returncode == 0


def git_changed_files(before_sha: str | None, previous_tag: str | None) -> list[str]:
    """Collect paths changed in the current push (`before_sha..HEAD`, `previous_tag..HEAD`, or `HEAD`)."""
    clean_before = (before_sha or "").strip()
    if clean_before and clean_before != ZERO_SHA and git_commit_exists(clean_before):
        return git_lines(["diff", "--name-only", f"{clean_before}..HEAD"])
    if previous_tag:
        return git_lines(["diff", "--name-only", f"{previous_tag}..HEAD"])
    return git_lines(["diff-tree", "--no-commit-id", "--name-only", "-r", "--root", "HEAD"])


def git_commit_messages(previous_tag: str | None) -> list[str]:
    """Collect commit messages between `previous_tag` and `HEAD` (or full `HEAD` history)."""
    rev_range = f"{previous_tag}..HEAD" if previous_tag else "HEAD"
    proc = subprocess.run(
        ["git", "log", rev_range, "--format=%B%x1e"],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return [entry.strip() for entry in proc.stdout.split("\x1e") if entry.strip()]


def write_github_output(path: str, values: dict[str, str]) -> None:
    """Append key=value pairs safely to `$GITHUB_OUTPUT`."""
    with open(path, "a", encoding="utf-8") as handle:
        for key, value in values.items():
            if "\n" in value or "\r" in value:
                raise ValueError(f"Output value for '{key}' cannot contain newlines")
            handle.write(f"{key}={value}\n")


def run_self_tests() -> int:
    """Execute built-in unit tests covering semver resolution and edge cases."""

    class NextVersionTests(unittest.TestCase):
        """Unit test suite for version parsing, ordering, and bump resolution."""

        def test_parse_and_numeric_ordering(self) -> None:
            """Ensure numeric semver comparison handles multi-digit minor/patch versions."""
            self.assertEqual(parse_semver("v0.10.2"), (0, 10, 2))
            self.assertIsNone(parse_semver("v1.2"))
            self.assertIsNone(parse_semver("0.1.3"))
            latest, ver = find_latest_semver_tag(["v0.1.3", "v0.9.9", "v0.10.0", "bad-tag"])
            self.assertEqual(latest, "v0.10.0")
            self.assertEqual(ver, (0, 10, 0))
            self.assertEqual(find_latest_semver_tag([]), (None, (0, 0, 0)))

        def test_detect_bump_from_conventional_commits(self) -> None:
            """Verify major, minor, and patch detection across commit messages."""
            self.assertEqual(detect_bump(["fix(ui): align padding", "docs: update README"]), "patch")
            self.assertEqual(detect_bump(["chore: deps", "feat(telemetry): add sensors"]), "minor")
            self.assertEqual(
                detect_bump(["feat(core)!: drop legacy abi", "fix: minor tweak"]),
                "major",
            )
            self.assertEqual(
                detect_bump(["feat: change api\n\nBREAKING CHANGE: requires macOS 15"]),
                "major",
            )

        def test_resolve_branch_tag_and_manual_paths(self) -> None:
            """Verify branch bumps, already-tagged skips, tag refs, and manual overrides."""
            branch_res = resolve_release(
                ref_type="branch",
                ref_name="main",
                explicit_version="",
                head_tags=[],
                all_tags=["v0.1.3", "v0.1.2"],
                commits=["feat(ui): new view"],
            )
            self.assertEqual(
                branch_res,
                {
                    "should_release": "true",
                    "tag": "v0.2.0",
                    "version": "0.2.0",
                    "previous_tag": "v0.1.3",
                    "bump": "minor",
                },
            )

            skipped_res = resolve_release(
                ref_type="branch",
                ref_name="main",
                explicit_version="",
                head_tags=["v0.1.3"],
                all_tags=["v0.1.3"],
                commits=[],
            )
            self.assertEqual(skipped_res["should_release"], "false")
            self.assertEqual(skipped_res["tag"], "v0.1.3")

            tag_res = resolve_release(
                ref_type="tag",
                ref_name="v1.2.3",
                explicit_version="",
                head_tags=["v1.2.3"],
                all_tags=["v1.2.3"],
                commits=[],
            )
            self.assertEqual(tag_res["should_release"], "true")
            self.assertEqual(tag_res["version"], "1.2.3")
            self.assertEqual(tag_res["bump"], "tag")

            manual_res = resolve_release(
                ref_type="branch",
                ref_name="main",
                explicit_version="0.5.0",
                head_tags=[],
                all_tags=["v0.1.3"],
                commits=[],
            )
            self.assertEqual(manual_res["tag"], "v0.5.0")
            self.assertEqual(manual_res["version"], "0.5.0")
            self.assertEqual(manual_res["bump"], "manual")

        def test_rejects_invalid_or_duplicate_versions(self) -> None:
            """Verify duplicate manual versions and malformed semver strings fail."""
            with self.assertRaises(ValueError):
                normalize_explicit_version("1.2")
            with self.assertRaises(ValueError):
                resolve_release(
                    ref_type="branch",
                    ref_name="main",
                    explicit_version="v0.1.3",
                    head_tags=[],
                    all_tags=["v0.1.3"],
                    commits=[],
                )
            with self.assertRaises(ValueError):
                resolve_release(
                    ref_type="tag",
                    ref_name="release-1",
                    explicit_version="",
                    head_tags=[],
                    all_tags=[],
                    commits=[],
                )

        def test_docs_only_detection_and_release_skipping(self) -> None:
            """Verify docs-only pushes skip automated releases while mixed/code or manual pushes proceed."""
            doc_paths = [
                "README.md",
                "AGENTS.md",
                "SECURITY.md",
                "docs/assets/a.png",
                "docs/plans/x.md",
                "LICENSE",
                ".github/ISSUE_TEMPLATE/bug.yml",
            ]
            code_paths = [
                "core/crates/macsweep-telemetry/src/lib.rs",
                "app/Sources/MacSweepKit/UI/MainWindowView.swift",
                "scripts/next-version.py",
                ".github/workflows/release.yml",
                "resources/ioc-hashes.json",
            ]

            for path in doc_paths:
                self.assertTrue(is_documentation_path(path), f"expected doc path: {path}")
            for path in code_paths:
                self.assertFalse(is_documentation_path(path), f"expected non-doc path: {path}")

            self.assertFalse(has_non_doc_changes(doc_paths))
            self.assertTrue(has_non_doc_changes(["README.md", "scripts/next-version.py"]))

            docs_only_res = resolve_release(
                ref_type="branch",
                ref_name="main",
                explicit_version="",
                head_tags=[],
                all_tags=["v0.2.0"],
                commits=["docs: update README and AGENTS guide"],
                changed_files=doc_paths,
            )
            self.assertEqual(
                docs_only_res,
                {
                    "should_release": "false",
                    "tag": "v0.2.0",
                    "version": "0.2.0",
                    "previous_tag": "v0.2.0",
                    "bump": "docs-only",
                },
            )

            mixed_res = resolve_release(
                ref_type="branch",
                ref_name="main",
                explicit_version="",
                head_tags=[],
                all_tags=["v0.2.0"],
                commits=["feat(ui): add thermal tab", "docs: update README"],
                changed_files=["README.md", "app/Sources/MacSweepKit/UI/ThermalSensorsView.swift"],
            )
            self.assertEqual(mixed_res["should_release"], "true")
            self.assertEqual(mixed_res["tag"], "v0.3.0")
            self.assertEqual(mixed_res["bump"], "minor")

            tag_override_res = resolve_release(
                ref_type="tag",
                ref_name="v0.2.1",
                explicit_version="",
                head_tags=[],
                all_tags=["v0.2.0"],
                commits=[],
                changed_files=doc_paths,
            )
            self.assertEqual(tag_override_res["should_release"], "true")
            self.assertEqual(tag_override_res["tag"], "v0.2.1")

            manual_override_res = resolve_release(
                ref_type="branch",
                ref_name="main",
                explicit_version="0.2.1",
                head_tags=[],
                all_tags=["v0.2.0"],
                commits=[],
                changed_files=doc_paths,
            )
            self.assertEqual(manual_override_res["should_release"], "true")
            self.assertEqual(manual_override_res["tag"], "v0.2.1")

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(NextVersionTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments, compute release version metadata, and optionally emit `$GITHUB_OUTPUT`."""
    parser = argparse.ArgumentParser(description="Resolve next MacSweep semantic release version.")
    parser.add_argument("--ref-type", default=os.environ.get("REF_TYPE", "branch"))
    parser.add_argument("--ref-name", default=os.environ.get("REF_NAME", "main"))
    parser.add_argument("--explicit-version", default=os.environ.get("EXPLICIT_VERSION", ""))
    parser.add_argument("--before-sha", default=os.environ.get("BEFORE_SHA", ""))
    parser.add_argument("--github-output", default=os.environ.get("GITHUB_OUTPUT", ""))
    parser.add_argument("--self-test", action="store_true", help="Run built-in unit tests and exit.")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_tests()

    all_tags = git_lines(["tag", "--list", "v*.*.*"])
    head_tags = git_lines(["tag", "--points-at", "HEAD", "--list", "v*.*.*"])
    prev_tag, _ = find_latest_semver_tag(all_tags)
    is_auto_branch = args.ref_type.strip() != "tag" and not args.explicit_version.strip()
    commits = git_commit_messages(prev_tag) if is_auto_branch else []
    changed_files = git_changed_files(args.before_sha, prev_tag) if is_auto_branch else None

    resolved = resolve_release(
        ref_type=args.ref_type,
        ref_name=args.ref_name,
        explicit_version=args.explicit_version,
        head_tags=head_tags,
        all_tags=all_tags,
        commits=commits,
        changed_files=changed_files,
    )

    for key, value in resolved.items():
        print(f"{key}={value}")

    if args.github_output:
        write_github_output(args.github_output, resolved)

    return 0


if __name__ == "__main__":
    sys.exit(main())
