#!/usr/bin/env python3
"""Converts an LCOV tracefile into SonarQube's generic test coverage XML format.

SonarQube Cloud natively imports LCOV for Rust (``sonar.rust.lcov.reportPaths``) but has no
equivalent LCOV importer for Swift Package Manager projects. This converter turns the
``llvm-cov export -format=lcov`` output produced by ``swift test --enable-code-coverage``
into the language-agnostic generic coverage format consumed by ``sonar.coverageReportPaths``.

Only ``SF:`` (source file), ``DA:`` (line hit counts), ``BRDA:`` (branch data) and
``end_of_record`` directives are interpreted; every other LCOV directive is ignored.
"""

from __future__ import annotations

import argparse
import os
import sys
import xml.etree.ElementTree as ET
from collections import OrderedDict
from pathlib import Path

COVERAGE_DIR = os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "coverage")


def coverage_file(name: str) -> Path:
    """Return the file called `name` (its last path component) inside the coverage folder."""
    return Path(os.path.normpath(os.path.join(COVERAGE_DIR, os.path.basename(name))))


def parse_lcov(lcov_text: str) -> "OrderedDict[str, dict]":
    """Parses LCOV text into an ordered mapping of source file path to coverage data.

    Each value is a dict with ``lines`` (line number -> hit count) and ``branches``
    (line number -> [covered_count, total_count]).
    """
    files: "OrderedDict[str, dict]" = OrderedDict()
    current: dict | None = None

    for raw_line in lcov_text.splitlines():
        line = raw_line.strip()
        if line.startswith("SF:"):
            source_path = line[3:].strip()
            current = files.setdefault(source_path, {"lines": {}, "branches": {}})
        elif line == "end_of_record":
            current = None
        elif current is None:
            continue
        elif line.startswith("DA:"):
            parts = line[3:].split(",")
            if len(parts) >= 2:
                try:
                    line_number, hits = int(parts[0]), int(parts[1])
                except ValueError:
                    continue
                if line_number > 0:
                    previous = current["lines"].get(line_number, 0)
                    current["lines"][line_number] = max(previous, hits)
        elif line.startswith("BRDA:"):
            parts = line[5:].split(",")
            if len(parts) >= 4:
                try:
                    line_number = int(parts[0])
                except ValueError:
                    continue
                taken = parts[3].strip()
                counters = current["branches"].setdefault(line_number, [0, 0])
                counters[1] += 1
                if taken not in ("-", "0"):
                    counters[0] += 1

    return files


def relativize(source_path: str, base_dir: Path) -> str:
    """Returns ``source_path`` relative to ``base_dir`` using POSIX separators.

    Paths already relative, or outside ``base_dir``, are returned normalized but unchanged so
    the caller can decide whether to keep or drop them.
    """
    candidate = Path(source_path)
    if not candidate.is_absolute():
        return candidate.as_posix()
    try:
        return candidate.resolve().relative_to(base_dir.resolve()).as_posix()
    except ValueError:
        return candidate.as_posix()


def build_xml(
    files: "OrderedDict[str, dict]",
    base_dir: Path,
    include_prefixes: list[str],
) -> tuple[ET.Element, int, int]:
    """Builds the generic coverage XML tree, returning it with kept and skipped file counts."""
    root = ET.Element("coverage", {"version": "1"})
    kept = 0
    skipped = 0

    for source_path, data in files.items():
        relative = relativize(source_path, base_dir)
        if os.path.isabs(relative):
            skipped += 1
            continue
        if include_prefixes and not any(relative.startswith(p) for p in include_prefixes):
            skipped += 1
            continue
        if not data["lines"]:
            skipped += 1
            continue

        file_element = ET.SubElement(root, "file", {"path": relative})
        for line_number in sorted(data["lines"]):
            hits = data["lines"][line_number]
            attributes = {
                "lineNumber": str(line_number),
                "covered": "true" if hits > 0 else "false",
            }
            branch = data["branches"].get(line_number)
            if branch and branch[1] > 0:
                attributes["branchesToCover"] = str(branch[1])
                attributes["coveredBranches"] = str(branch[0])
            ET.SubElement(file_element, "lineToCover", attributes)
        kept += 1

    return root, kept, skipped


def main(argv: list[str]) -> int:
    """Parses CLI arguments, converts the LCOV input, and writes the generic coverage XML."""
    parser = argparse.ArgumentParser(
        description="Convert an LCOV tracefile to SonarQube generic test coverage XML."
    )
    parser.add_argument("--input", required=True, help="Name of the LCOV tracefile to read, inside coverage/.")
    parser.add_argument("--output", required=True, help="Name of the generic coverage XML to write, inside coverage/.")
    parser.add_argument(
        "--base-dir",
        default=".",
        help="Project base directory that emitted paths are made relative to (default: cwd).",
    )
    parser.add_argument(
        "--include-prefix",
        action="append",
        default=[],
        metavar="PREFIX",
        help="Keep only files whose relative path starts with PREFIX (repeatable).",
    )
    args = parser.parse_args(argv)

    input_path, output_path = coverage_file(args.input), coverage_file(args.output)
    if not input_path.is_file():
        print(f"error: LCOV input not found: {input_path}", file=sys.stderr)
        return 1

    files = parse_lcov(input_path.read_text(encoding="utf-8", errors="replace"))
    root, kept, skipped = build_xml(files, Path(args.base_dir), args.include_prefix)

    if kept == 0:
        print(
            f"error: no coverable files resolved from {input_path} "
            f"(parsed={len(files)}, skipped={skipped})",
            file=sys.stderr,
        )
        return 1

    output_path.parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(root).write(output_path, encoding="UTF-8", xml_declaration=True)

    print(f"Wrote {output_path} ({kept} files, {skipped} skipped)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
