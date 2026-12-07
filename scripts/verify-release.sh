#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEFAULT_PUBLIC_KEY="$REPO_ROOT/resources/release-signing-pub.json"
DEFAULT_CONTEXT="macsweep-release-sha256sums-v1"

# Prints CLI usage instructions for verifying hybrid post-quantum release manifests and artifacts.
usage() {
    cat <<'EOF'
Usage:
  ./scripts/verify-release.sh --checksums <SHA256SUMS.txt> --signature <SHA256SUMS.txt.pqc.sig.json> [--public-key <pub.json>] [--artifact <file>]...

Options:
  --checksums   Path to SHA256SUMS.txt manifest (required).
  --signature   Path to SHA256SUMS.txt.pqc.sig.json detached hybrid signature (required).
  --public-key  Path to hybrid Ed25519 + ML-DSA-65 public key JSON (defaults to resources/release-signing-pub.json).
  --artifact    Specific release file(s) (.dmg/.zip) to verify against SHA256SUMS.txt. If omitted, verifies all listed files present alongside SHA256SUMS.txt.
  -h, --help    Show this help message.
EOF
}

# Builds or locates the macsweep-release-sign CLI verifier binary and echoes its path.
resolve_verifier_bin() {
    local release_bin="$REPO_ROOT/core/target/release/macsweep-release-sign"
    if [[ -x "$release_bin" ]]; then
        printf '%s\n' "$release_bin"
        return 0
    fi

    echo "==> Building macsweep-release-sign (release)..." >&2
    cargo build \
        --locked \
        --release \
        --bin macsweep-release-sign \
        -p macsweep-security \
        --manifest-path "$REPO_ROOT/core/Cargo.toml" >&2
    printf '%s\n' "$release_bin"
}

# Verifies SHA-256 digest of a single artifact file against SHA256SUMS.txt entries.
verify_artifact_sha256() {
    local checksums_file="$1"
    local artifact_path="$2"
    local artifact_name expected actual

    if [[ ! -f "$artifact_path" ]]; then
        echo "error: release artifact not found: $artifact_path" >&2
        return 1
    fi

    artifact_name="$(basename "$artifact_path")"
    expected=""
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -z "$line" ]] && continue
        local digest filename
        digest="${line%%[[:space:]]*}"
        filename="${line#"$digest"}"
        filename="${filename#"${filename%%[![:space:]]*}"}"
        filename="${filename#\*}"
        filename="$(basename "$filename")"
        if [[ "$filename" == "$artifact_name" ]]; then
            expected="$(printf '%s' "$digest" | tr '[:upper:]' '[:lower:]')"
            break
        fi
    done < "$checksums_file"

    if [[ -z "$expected" ]]; then
        echo "error: no SHA256SUMS.txt entry found for $artifact_name" >&2
        return 1
    fi

    actual="$(shasum -a 256 "$artifact_path" | awk '{print tolower($1)}')"
    if [[ "$actual" != "$expected" ]]; then
        echo "error: SHA-256 mismatch for $artifact_name (expected $expected, got $actual)" >&2
        return 1
    fi

    echo "OK   SHA-256 verified: $artifact_name ($actual)"
}

# Parses arguments, validates the hybrid Ed25519 + ML-DSA-65 signature, and verifies matching artifacts.
main() {
    local checksums_file=""
    local signature_file=""
    local public_key_file="$DEFAULT_PUBLIC_KEY"
    local artifacts=()

    while [[ "$#" -gt 0 ]]; do
        case "$1" in
            --checksums)
                checksums_file="${2:-}"
                shift 2
                ;;
            --signature)
                signature_file="${2:-}"
                shift 2
                ;;
            --public-key)
                public_key_file="${2:-}"
                shift 2
                ;;
            --artifact)
                artifacts+=("${2:-}")
                shift 2
                ;;
            -h|--help)
                usage
                return 0
                ;;
            *)
                echo "error: unknown option '$1'" >&2
                usage >&2
                return 2
                ;;
        esac
    done

    if [[ -z "$checksums_file" || -z "$signature_file" ]]; then
        echo "error: --checksums and --signature are required" >&2
        usage >&2
        return 2
    fi
    if [[ ! -f "$checksums_file" ]]; then
        echo "error: checksums manifest not found: $checksums_file" >&2
        return 1
    fi
    if [[ ! -f "$signature_file" ]]; then
        echo "error: hybrid signature file not found: $signature_file" >&2
        return 1
    fi
    if [[ ! -f "$public_key_file" ]]; then
        echo "error: public key bundle not found: $public_key_file" >&2
        return 1
    fi

    local verifier_bin
    verifier_bin="$(resolve_verifier_bin)"

    echo "==> Verifying hybrid Ed25519 + ML-DSA-65 signature..."
    "$verifier_bin" verify \
        --payload "$checksums_file" \
        --signature "$signature_file" \
        --public-key "$public_key_file" \
        --context "$DEFAULT_CONTEXT"

    local checksums_dir
    checksums_dir="$(cd "$(dirname "$checksums_file")" && pwd)"
    local verified_count=0

    if [[ "${#artifacts[@]}" -gt 0 ]]; then
        for artifact_path in "${artifacts[@]}"; do
            verify_artifact_sha256 "$checksums_file" "$artifact_path"
            verified_count=$((verified_count + 1))
        done
    else
        local -a discovered=()
        while IFS= read -r line || [[ -n "$line" ]]; do
            [[ -z "$line" ]] && continue
            local digest filename candidate
            digest="${line%%[[:space:]]*}"
            filename="${line#"$digest"}"
            filename="${filename#"${filename%%[![:space:]]*}"}"
            filename="${filename#\*}"
            filename="$(basename "$filename")"
            candidate="$checksums_dir/$filename"
            if [[ -f "$candidate" ]]; then
                discovered+=("$candidate")
            fi
        done < "$checksums_file"

        local candidate_path
        if [[ "${#discovered[@]}" -gt 0 ]]; then
            for candidate_path in "${discovered[@]}"; do
                verify_artifact_sha256 "$checksums_file" "$candidate_path"
                verified_count=$((verified_count + 1))
            done
        fi
    fi

    if [[ "$verified_count" -eq 0 ]]; then
        echo "warning: signature verified, but no matching release archive files were found in $checksums_dir" >&2
    fi

    echo "==> Release verification completed successfully."
}

main "$@"
