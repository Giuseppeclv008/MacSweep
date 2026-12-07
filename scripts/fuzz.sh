#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

ITERS=5000
SEED="random"
RUN_RUST=true
RUN_SWIFT=true
TMP_SWIFTPM_LIBS=""

# Removes the temporary SwiftPM compatibility libs directory on script exit.
cleanup() {
  if [[ -n "${TMP_SWIFTPM_LIBS}" && -d "${TMP_SWIFTPM_LIBS}" ]]; then
    rm -rf "${TMP_SWIFTPM_LIBS}"
  fi
}
trap cleanup EXIT INT TERM

# Prints CLI usage instructions for running deterministic or random Rust/Swift fuzz campaigns.
usage() {
  cat <<'EOF'
Usage: ./scripts/fuzz.sh [options]

Options:
  --iters N       Number of fuzz iterations per target (default: 5000)
  --seed VALUE    Unsigned 64-bit integer seed or "random" (default: random)
  --rust-only     Run only Rust fuzz targets
  --swift-only    Run only Swift fuzz targets
  -h, --help      Show this help message
EOF
}

# Resolves a concrete 64-bit seed when "random" is requested so runs are replayable.
resolve_seed() {
  local requested="$1"
  if [[ "${requested}" == "random" ]]; then
    python3 -c 'import secrets; print(secrets.randbits(64))'
  elif [[ "${requested}" =~ ^[0-9]+$ ]]; then
    echo "${requested}"
  else
    echo "error: invalid --seed '${requested}' (expected integer or 'random')" >&2
    exit 1
  fi
}

# Parses CLI flags into ITERS, SEED, RUN_RUST, and RUN_SWIFT globals.
parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --iters)
        if [[ $# -lt 2 ]] || ! [[ "$2" =~ ^[1-9][0-9]*$ ]]; then
          echo "error: --iters requires a positive integer" >&2
          exit 1
        fi
        ITERS="$2"
        shift 2
        ;;
      --seed)
        if [[ $# -lt 2 ]]; then
          echo "error: --seed requires a value" >&2
          exit 1
        fi
        SEED="$2"
        shift 2
        ;;
      --rust-only)
        RUN_RUST=true
        RUN_SWIFT=false
        shift
        ;;
      --swift-only)
        RUN_RUST=false
        RUN_SWIFT=true
        shift
        ;;
      -h|--help)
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

# Runs Rust workspace fuzz tests with locked dependencies and the resolved seed/iteration config.
run_rust_fuzz() {
  local seed="$1"
  local iters="$2"
  echo "==> Running Rust fuzz suites (iters=${iters}, seed=${seed})..."
  MACSWEEP_FUZZ_SEED="${seed}" MACSWEEP_FUZZ_ITERS="${iters}" \
    cargo test --locked --workspace --manifest-path "${REPO_ROOT}/core/Cargo.toml" fuzz
}

# Configures a temporary SwiftPM libs directory stripped of orphaned private interfaces for Apple CLT.
prepare_swiftpm_libs() {
  if [[ -n "${SWIFTPM_CUSTOM_LIBS_DIR:-}" ]]; then
    return
  fi

  local clt_pm_dir="/Library/Developer/CommandLineTools/usr/lib/swift/pm"
  local active_dev_dir
  active_dev_dir="$(xcode-select -p 2>/dev/null || true)"
  if [[ "${active_dev_dir}" == "/Library/Developer/CommandLineTools" ]] \
    && [[ -d "${clt_pm_dir}/ManifestAPI" && -d "${clt_pm_dir}/PluginAPI" ]] \
    && [[ -n "$(find "${clt_pm_dir}/ManifestAPI" "${clt_pm_dir}/PluginAPI" -name '*.private.swiftinterface' -print -quit 2>/dev/null)" ]]; then
    TMP_SWIFTPM_LIBS="$(mktemp -d)"
    cp -R "${clt_pm_dir}/ManifestAPI" "${TMP_SWIFTPM_LIBS}/ManifestAPI"
    cp -R "${clt_pm_dir}/PluginAPI" "${TMP_SWIFTPM_LIBS}/PluginAPI"
    find "${TMP_SWIFTPM_LIBS}" -name '*.private.swiftinterface' -delete
    export SWIFTPM_CUSTOM_LIBS_DIR="${TMP_SWIFTPM_LIBS}"
  fi
}

# Rebuilds the release Rust static library and runs Swift FuzzTests under SwiftPM.
run_swift_fuzz() {
  local seed="$1"
  local iters="$2"
  echo "==> Building Rust FFI release static library..."
  cargo build --locked --release -p macsweep-ffi --manifest-path "${REPO_ROOT}/core/Cargo.toml"

  prepare_swiftpm_libs

  echo "==> Running Swift fuzz suite (iters=${iters}, seed=${seed})..."
  local swift_args=(
    test
    --package-path "${REPO_ROOT}/app"
    --arch arm64
    --disable-automatic-resolution
    --filter FuzzTests
  )
  if [[ -n "${MACSWEEP_SWIFT_DISABLE_SANDBOX:-}" ]]; then
    swift_args+=(--disable-sandbox)
  fi
  local clt_plugin_dir="/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing"
  if [[ -d "${clt_plugin_dir}" ]]; then
    swift_args+=(-Xswiftc -plugin-path -Xswiftc "${clt_plugin_dir}")
  fi

  MACSWEEP_FUZZ_SEED="${seed}" MACSWEEP_FUZZ_ITERS="${iters}" \
    swift "${swift_args[@]}"
}

# Entrypoint coordinating argument parsing and selected Rust/Swift fuzz executions.
main() {
  parse_args "$@"
  local concrete_seed
  concrete_seed="$(resolve_seed "${SEED}")"
  echo "MacSweep Fuzz Runner — replay with: ./scripts/fuzz.sh --iters ${ITERS} --seed ${concrete_seed}"

  if [[ "${RUN_RUST}" == "true" ]]; then
    run_rust_fuzz "${concrete_seed}" "${ITERS}"
  fi
  if [[ "${RUN_SWIFT}" == "true" ]]; then
    run_swift_fuzz "${concrete_seed}" "${ITERS}"
  fi
  echo "==> Fuzz run passed cleanly (seed=${concrete_seed}, iters=${ITERS})."
}

main "$@"
