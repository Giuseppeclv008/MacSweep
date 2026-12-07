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


def resolve_release(
    ref_type: str,
    ref_name: str,
    explicit_version: str,
    head_tags: list[str],
    all_tags: list[str],
    commits: list[str],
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

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(NextVersionTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments, compute release version metadata, and optionally emit `$GITHUB_OUTPUT`."""
    parser = argparse.ArgumentParser(description="Resolve next MacSweep semantic release version.")
    parser.add_argument("--ref-type", default=os.environ.get("REF_TYPE", "branch"))
    parser.add_argument("--ref-name", default=os.environ.get("REF_NAME", "main"))
    parser.add_argument("--explicit-version", default=os.environ.get("EXPLICIT_VERSION", ""))
    parser.add_argument("--github-output", default=os.environ.get("GITHUB_OUTPUT", ""))
    parser.add_argument("--self-test", action="store_true", help="Run built-in unit tests and exit.")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_tests()

    all_tags = git_lines(["tag", "--list", "v*.*.*"])
    head_tags = git_lines(["tag", "--points-at", "HEAD", "--list", "v*.*.*"])
    prev_tag, _ = find_latest_semver_tag(all_tags)
    commits = git_commit_messages(prev_tag) if args.ref_type != "tag" and not args.explicit_version.strip() else []

    resolved = resolve_release(
        ref_type=args.ref_type,
        ref_name=args.ref_name,
        explicit_version=args.explicit_version,
        head_tags=head_tags,
        all_tags=all_tags,
        commits=commits,
    )

    for key, value in resolved.items():
        print(f"{key}={value}")

    if args.github_output:
        write_github_output(args.github_output, resolved)

    return 0


if __name__ == "__main__":
    sys.exit(main())
