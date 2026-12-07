#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUTPUT_DIR="${REPO_ROOT}/coverage"
RUST_LCOV="${OUTPUT_DIR}/rust-lcov.info"
SWIFT_LCOV="${OUTPUT_DIR}/swift-lcov.info"
SWIFT_SONAR_XML="${OUTPUT_DIR}/swift-coverage.xml"
RUN_RUST=true
RUN_SWIFT=true

# Prints CLI usage instructions for generating Rust and Swift coverage reports.
usage() {
    cat <<'EOF'
Usage: ./scripts/coverage.sh [options]

Generates test coverage reports for SonarQube Cloud import:
  coverage/rust-lcov.info     LCOV tracefile  -> sonar.rust.lcov.reportPaths
  coverage/swift-coverage.xml Generic XML     -> sonar.coverageReportPaths

Options:
  --rust-only     Generate only the Rust coverage report
  --swift-only    Generate only the Swift coverage report
  -h, --help      Show this help message
EOF
}

# Parses CLI flags into the RUN_RUST and RUN_SWIFT globals.
parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --rust-only)
                RUN_SWIFT=false
                shift
                ;;
            --swift-only)
                RUN_RUST=false
                shift
                ;;
            -h | --help)
                usage
                exit 0
                ;;
            *)
                echo "error: unknown option '$1'" >&2
                usage >&2
                exit 1
                ;;
        esac
    done
}

# Exports LLVM_COV/LLVM_PROFDATA when the rustup llvm-tools component is unavailable.
#
# cargo-llvm-cov prefers the toolchain-provided llvm-tools-preview component. Homebrew Rust
# installs ship without rustup, so fall back to a Homebrew LLVM whose major version matches
# the rustc LLVM version; a mismatch produces unparsable profraw data.
resolve_llvm_tools() {
    if [[ -n "${LLVM_COV:-}" && -n "${LLVM_PROFDATA:-}" ]]; then
        return 0
    fi
    if command -v rustup >/dev/null 2>&1 \
        && grep -q '^llvm-tools' < <(rustup component list --installed 2>/dev/null); then
        return 0
    fi

    local brew_llvm="/opt/homebrew/opt/llvm/bin"
    if [[ ! -x "${brew_llvm}/llvm-cov" || ! -x "${brew_llvm}/llvm-profdata" ]]; then
        return 0
    fi

    local rustc_llvm brew_llvm_version
    rustc_llvm="$(rustc --version --verbose | awk -F'[ .]' '/^LLVM version:/ {print $3}')"
    brew_llvm_version="$("${brew_llvm}/llvm-cov" --version | awk -F'[ .]' '/LLVM version/ {print $4}')"
    if [[ -n "${rustc_llvm}" && "${rustc_llvm}" == "${brew_llvm_version}" ]]; then
        echo "==> Using Homebrew LLVM ${brew_llvm_version} for coverage instrumentation"
        export LLVM_COV="${brew_llvm}/llvm-cov"
        export LLVM_PROFDATA="${brew_llvm}/llvm-profdata"
    else
        echo "warning: rustc LLVM '${rustc_llvm}' != Homebrew LLVM '${brew_llvm_version}'; not overriding LLVM tools" >&2
    fi
}

# Rewrites absolute SF: paths in an LCOV tracefile to repository-relative paths.
#
# Reports are produced on a macOS runner but imported by the Sonar scanner on a Linux runner,
# where the absolute workspace path does not exist; Sonar then silently drops the coverage.
relativize_lcov() {
    local lcov_file="$1"
    python3 -I - "$lcov_file" "$REPO_ROOT" <<'PY'
import pathlib
import sys

lcov_path = pathlib.Path(sys.argv[1])
repo_root = sys.argv[2].rstrip("/") + "/"
lines = lcov_path.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
rewritten = 0
output = []
for line in lines:
    if line.startswith("SF:" + repo_root):
        line = "SF:" + line[3 + len(repo_root):]
        rewritten += 1
    output.append(line)
lcov_path.write_text("".join(output), encoding="utf-8")
print(f"    relativized {rewritten} SF: paths in {lcov_path.name}")
PY
}

# Generates the Rust workspace LCOV coverage report via cargo-llvm-cov.
generate_rust_coverage() {
    if ! cargo llvm-cov --version >/dev/null 2>&1; then
        echo "error: cargo-llvm-cov not installed (cargo install cargo-llvm-cov --locked)" >&2
        return 1
    fi

    resolve_llvm_tools

    echo "==> Generating Rust coverage (cargo llvm-cov)..."
    cargo llvm-cov \
        --locked \
        --workspace \
        --manifest-path "${REPO_ROOT}/core/Cargo.toml" \
        --lcov \
        --output-path "${RUST_LCOV}"

    relativize_lcov "${RUST_LCOV}"
    echo "    wrote ${RUST_LCOV}"
}

# Locates the SwiftPM code coverage profdata file and echoes its path.
find_swift_profdata() {
    local bin_path="$1"
    local candidate="${bin_path}/codecov/default.profdata"
    if [[ -f "$candidate" ]]; then
        printf '%s\n' "$candidate"
        return 0
    fi

    local found
    found="$(find "${REPO_ROOT}/app/.build" -name 'default.profdata' -type f -print -quit 2>/dev/null || true)"
    if [[ -n "$found" ]]; then
        printf '%s\n' "$found"
        return 0
    fi

    echo "error: could not locate default.profdata under app/.build" >&2
    return 1
}

# Locates the compiled XCTest bundle executable used as llvm-cov's instrumented binary.
find_swift_test_binary() {
    local bin_path="$1"
    local search_root
    local inner
    for search_root in "${bin_path}" "${REPO_ROOT}/app/.build"; do
        [[ -d "$search_root" ]] || continue
        inner="$(find "$search_root" -type f -perm -111 -path '*.xctest/Contents/MacOS/*' -print -quit 2>/dev/null || true)"
        if [[ -n "$inner" ]]; then
            printf '%s\n' "$inner"
            return 0
        fi
    done

    echo "error: could not locate a built .xctest binary under app/.build" >&2
    return 1
}

# Runs the Swift test suite with coverage enabled and converts the profile to Sonar generic XML.
generate_swift_coverage() {
    echo "==> Running Swift tests with code coverage..."
    swift test \
        --package-path "${REPO_ROOT}/app" \
        --disable-automatic-resolution \
        --enable-code-coverage

    local bin_path profdata test_binary llvm_cov
    bin_path="$(swift build --package-path "${REPO_ROOT}/app" --disable-automatic-resolution --show-bin-path)"
    profdata="$(find_swift_profdata "$bin_path")"
    test_binary="$(find_swift_test_binary "$bin_path")"

    llvm_cov="$(xcrun --find llvm-cov 2>/dev/null || command -v llvm-cov || true)"
    if [[ -z "$llvm_cov" ]]; then
        echo "error: llvm-cov not found (install Xcode Command Line Tools)" >&2
        return 1
    fi

    echo "==> Exporting Swift LCOV from $(basename "$test_binary")..."
    "$llvm_cov" export \
        -format=lcov \
        -instr-profile "$profdata" \
        "$test_binary" > "${SWIFT_LCOV}"

    relativize_lcov "${SWIFT_LCOV}"

    echo "==> Converting Swift LCOV to SonarQube generic coverage XML..."
    python3 -I "${SCRIPT_DIR}/lcov-to-sonar-generic.py" \
        --input "${SWIFT_LCOV}" \
        --output "${SWIFT_SONAR_XML}" \
        --base-dir "${REPO_ROOT}" \
        --include-prefix "app/Sources"

    echo "    wrote ${SWIFT_SONAR_XML}"
}

# Orchestrates report generation into the coverage/ output directory.
main() {
    parse_args "$@"
    mkdir -p "${OUTPUT_DIR}"

    if [[ "${RUN_RUST}" == true ]]; then
        generate_rust_coverage
    fi
    if [[ "${RUN_SWIFT}" == true ]]; then
        generate_swift_coverage
    fi

    echo "==> Coverage generation completed."
}

main "$@"
