#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CORE_MANIFEST="$REPO_ROOT/core/Cargo.toml"
SWIFT_FORMAT_CFG="$REPO_ROOT/.swift-format"
TMP_SWIFT_OUT=""

# Removes the temporary Swift formatting scratch file on script exit.
cleanup() {
    if [[ -n "$TMP_SWIFT_OUT" && -f "$TMP_SWIFT_OUT" ]]; then
        rm -f "$TMP_SWIFT_OUT"
    fi
}
trap cleanup EXIT INT TERM

# Prints CLI usage instructions for formatting or checking repository style.
usage() {
    cat <<'EOF'
Usage: ./scripts/format.sh [--fix | --check]

Modes:
  --fix    (default) Format all Rust and Swift files in place and validate script syntax.
  --check  Verify Rust formatting, Swift formatting, and script syntax without modifying files.
EOF
}

# Formats all crates in the Rust workspace using core/rustfmt.toml rules.
format_rust() {
    echo "==> Formatting Rust workspace (cargo fmt)..."
    cargo fmt --all --manifest-path "$CORE_MANIFEST"
}

# Checks all Rust files against core/rustfmt.toml rules without modifying files.
check_rust() {
    echo "==> Checking Rust formatting (cargo fmt --check)..."
    cargo fmt --all --manifest-path "$CORE_MANIFEST" -- --check
}

# Formats all Swift source, test, and icon generator files in place using .swift-format.
format_swift() {
    echo "==> Formatting Swift files (swift format)..."
    swift format format \
        --in-place \
        --parallel \
        --configuration "$SWIFT_FORMAT_CFG" \
        --recursive \
        "$REPO_ROOT/app/Sources" \
        "$REPO_ROOT/app/Tests" \
        "$REPO_ROOT/scripts/generate-app-icon.swift"
}

# Checks all Swift files against .swift-format without modifying files on disk.
check_swift() {
    echo "==> Checking Swift formatting (swift format)..."
    TMP_SWIFT_OUT="$(mktemp)"
    local failures=0

    while IFS= read -r -d '' file; do
        swift format format --configuration "$SWIFT_FORMAT_CFG" "$file" > "$TMP_SWIFT_OUT"
        if ! cmp -s "$file" "$TMP_SWIFT_OUT"; then
            echo "Unformatted Swift file: ${file#"$REPO_ROOT"/}" >&2
            diff -u "$file" "$TMP_SWIFT_OUT" | head -n 40 >&2 || true
            failures=1
        fi
    done < <(find "$REPO_ROOT/app/Sources" "$REPO_ROOT/app/Tests" "$REPO_ROOT/scripts/generate-app-icon.swift" -name '*.swift' -print0)

    if [[ "$failures" -ne 0 ]]; then
        echo "error: Swift formatting check failed. Run ./scripts/format.sh to fix." >&2
        return 1
    fi
}

# Validates shell and Python script syntax without creating bytecode caches.
check_scripts() {
    echo "==> Validating shell and Python script syntax..."
    bash -n "$REPO_ROOT"/scripts/*.sh
    if command -v shellcheck >/dev/null 2>&1; then
        shellcheck "$REPO_ROOT"/scripts/*.sh
    fi
    python3 -B -c 'import ast, pathlib, sys; [ast.parse(pathlib.Path(p).read_text(encoding="utf-8"), filename=p) for p in sys.argv[1:]]' "$REPO_ROOT"/scripts/*.py
}

# Parses CLI flags and executes format-in-place or non-mutating verification mode.
main() {
    local mode="${1:---fix}"
    case "$mode" in
        --fix)
            format_rust
            format_swift
            check_scripts
            echo "==> Formatting complete."
            ;;
        --check)
            check_rust
            check_swift
            check_scripts
            echo "==> All formatting checks passed."
            ;;
        -h|--help)
            usage
            ;;
        *)
            echo "error: unknown option '$mode'" >&2
            usage >&2
            return 2
            ;;
    esac
}

main "$@"
