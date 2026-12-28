#!/usr/bin/env bash
set -eEuo pipefail

readonly POCKETIC_VERSION="16.1.0"
readonly WORKDIR="$(pwd)"
export POCKET_IC_BIN="${WORKDIR}/pocket-ic"
export CARGO_TARGET_DIR="${WORKDIR}/target"
export CANISTER_WASM_PATH="${CARGO_TARGET_DIR}/wasm32-unknown-unknown/release/ic_custom_domains_canister.wasm"
# Separate target dir: the `bench` feature adds test-only instrumentation endpoints that must
# never ship in the WASM used by the other (non-`--features bench`) tests above.
export BENCH_CANISTER_TARGET_DIR="${WORKDIR}/target/bench"
export BENCH_CANISTER_WASM_PATH="${BENCH_CANISTER_TARGET_DIR}/wasm32-unknown-unknown/release/ic_custom_domains_canister.wasm"
# PoC canister implementing the IC SMTP protocol, used by the SMTP E2E tests.
export SMTP_CANISTER_WASM_PATH="${CARGO_TARGET_DIR}/wasm32-unknown-unknown/release/ic_smtp_poc_canister.wasm"
# Last canister version that kept the authorized principal only on the heap, used to test
# upgrades from it. Built from its own source tree into a separate target dir.
readonly LEGACY_CANISTER_COMMIT="25c336ed19d039475aaa5fc3044e439f3087fc0a"
readonly LEGACY_CANISTER_SRC_DIR="${WORKDIR}/target/legacy-canister-src"
readonly LEGACY_CANISTER_TARGET_DIR="${WORKDIR}/target/legacy-canister"
export LEGACY_CANISTER_WASM_PATH="${LEGACY_CANISTER_TARGET_DIR}/wasm32-unknown-unknown/release/ic_custom_domains_canister.wasm"
# Last canister version that certifies the registrations but keeps no log of their changes, used
# to test round trips through it. Built from its own source tree into a separate target dir.
readonly PRE_LOG_CANISTER_COMMIT="49799e553e2c80ae26701d80bcbb5aa0bc663d53"
readonly PRE_LOG_CANISTER_SRC_DIR="${WORKDIR}/target/pre-log-canister-src"
readonly PRE_LOG_CANISTER_TARGET_DIR="${WORKDIR}/target/pre-log-canister"
export PRE_LOG_CANISTER_WASM_PATH="${PRE_LOG_CANISTER_TARGET_DIR}/wasm32-unknown-unknown/release/ic_custom_domains_canister.wasm"

log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*" >&2; }

# `sha256sum` is GNU coreutils and is absent from a stock macOS, which ships `shasum` instead.
if command -v sha256sum >/dev/null 2>&1; then
  sha256_verify() { echo "$1  $2" | sha256sum -c -; }
else
  sha256_verify() { echo "$1  $2" | shasum -a 256 -c -; }
fi

# PocketIC publishes a separate binary per platform, so pick the one matching this host and pin
# its checksum - the same per-platform selection that `ic-bn-lib/src/tests/pebble.rs` already
# does for Pebble. Without this, any host that is not Linux/x86_64 silently downloads a binary
# it cannot exec, and every PocketIC-backed integration test fails at startup with
# "Unexpected PocketIC server version: got ``".
case "$(uname -s)/$(uname -m)" in
  Linux/x86_64)
    POCKETIC_PLATFORM="x86_64-linux"
    POCKETIC_CHECKSUM="131219d90dcf9bf6f3ed8ee02d8f55504ea24a6db382f5680675b7bd6b7ed3bf" ;;
  Linux/aarch64 | Linux/arm64)
    POCKETIC_PLATFORM="arm64-linux"
    POCKETIC_CHECKSUM="83e16ef92cafab5a0b155b8db868c28191b92915e4fba04c76544cca09081ab1" ;;
  Darwin/x86_64)
    POCKETIC_PLATFORM="x86_64-darwin"
    POCKETIC_CHECKSUM="af9ad2d781530a43556ef2d1c8f93db99a2425c6cabdc78520f61922399ed530" ;;
  Darwin/arm64)
    POCKETIC_PLATFORM="arm64-darwin"
    POCKETIC_CHECKSUM="9ae843fbb7ae6c6eb30137671c8629a80ef53b3a3652eb85b344847ac39f9fcd" ;;
  *)
    log "Unsupported platform for PocketIC: $(uname -s)/$(uname -m)"
    exit 1 ;;
esac
readonly POCKETIC_PLATFORM POCKETIC_CHECKSUM
readonly POCKETIC_URL="https://github.com/dfinity/pocketic/releases/download/${POCKETIC_VERSION}/pocket-ic-${POCKETIC_PLATFORM}.gz"

log "Downloading PocketIC v${POCKETIC_VERSION} for ${POCKETIC_PLATFORM}"
curl -fsSL --retry 3 --retry-delay 5 "${POCKETIC_URL}" -o pocket-ic.gz || {
  log "Failed to download PocketIC"
  exit 1
}
sha256_verify "${POCKETIC_CHECKSUM}" pocket-ic.gz || {
  log "PocketIC checksum verification failed"
  exit 1
}
log "Extracting PocketIC"
gzip -df pocket-ic.gz || { log "Failed to extract PocketIC"; exit 1; }
chmod +x "${POCKET_IC_BIN}" || { log "Failed to make PocketIC executable"; exit 1; }
log "PocketIC setup completed"

log "Building the canister wasm"
cargo build --package ic-custom-domains-canister --target wasm32-unknown-unknown --release || { log "Failed to build the canister wasm"; exit 1; }
log "Canister wasm built successfully at ${CANISTER_WASM_PATH}"

log "Building the canister wasm with the bench feature"
CARGO_TARGET_DIR="${BENCH_CANISTER_TARGET_DIR}" cargo build --package ic-custom-domains-canister --target wasm32-unknown-unknown --release --features bench || { log "Failed to build the bench canister wasm"; exit 1; }
log "Bench canister wasm built successfully at ${BENCH_CANISTER_WASM_PATH}"

log "Building the SMTP PoC canister wasm"
cargo build --package ic-smtp-poc-canister --target wasm32-unknown-unknown --release || { log "Failed to build the SMTP PoC canister wasm"; exit 1; }
log "SMTP PoC canister wasm built successfully at ${SMTP_CANISTER_WASM_PATH}"

log "Building the legacy canister wasm from ${LEGACY_CANISTER_COMMIT}"
git cat-file -e "${LEGACY_CANISTER_COMMIT}^{commit}" 2>/dev/null \
  || git fetch --depth=1 origin "${LEGACY_CANISTER_COMMIT}" \
  || { log "Failed to fetch ${LEGACY_CANISTER_COMMIT}"; exit 1; }
rm -rf "${LEGACY_CANISTER_SRC_DIR}" && mkdir -p "${LEGACY_CANISTER_SRC_DIR}"
git archive "${LEGACY_CANISTER_COMMIT}" | tar -x -C "${LEGACY_CANISTER_SRC_DIR}" || { log "Failed to extract the legacy canister source"; exit 1; }
CARGO_TARGET_DIR="${LEGACY_CANISTER_TARGET_DIR}" cargo build --manifest-path "${LEGACY_CANISTER_SRC_DIR}/Cargo.toml" --package ic-custom-domains-canister --target wasm32-unknown-unknown --release --locked || { log "Failed to build the legacy canister wasm"; exit 1; }
log "Legacy canister wasm built successfully at ${LEGACY_CANISTER_WASM_PATH}"

log "Building the canister wasm without the log of changes from ${PRE_LOG_CANISTER_COMMIT}"
git cat-file -e "${PRE_LOG_CANISTER_COMMIT}^{commit}" 2>/dev/null \
  || git fetch --depth=1 origin "${PRE_LOG_CANISTER_COMMIT}" \
  || { log "Failed to fetch ${PRE_LOG_CANISTER_COMMIT}"; exit 1; }
rm -rf "${PRE_LOG_CANISTER_SRC_DIR}" && mkdir -p "${PRE_LOG_CANISTER_SRC_DIR}"
git archive "${PRE_LOG_CANISTER_COMMIT}" | tar -x -C "${PRE_LOG_CANISTER_SRC_DIR}" || { log "Failed to extract the canister source without the log"; exit 1; }
CARGO_TARGET_DIR="${PRE_LOG_CANISTER_TARGET_DIR}" cargo build --manifest-path "${PRE_LOG_CANISTER_SRC_DIR}/Cargo.toml" --package ic-custom-domains-canister --target wasm32-unknown-unknown --release --locked || { log "Failed to build the canister wasm without the log"; exit 1; }
log "Canister wasm without the log built successfully at ${PRE_LOG_CANISTER_WASM_PATH}"

log "Running canister interface compatibility test (without bench feature)"
cargo test --profile dev -p ic-custom-domains-canister --lib || { log "Canister unit tests failed"; exit 1; }

log "Running unit tests using all features enabled"
cargo test --all-features --profile dev --workspace --lib || { log "Unit tests failed"; exit 1; }
log "Unit tests completed successfully"

log "Running integration tests with all features enabled"
# Run with 1 thread to avoid race conditions when multiple tests run Pebble concurrently on the same port
cargo test --all-features --profile dev --workspace -- --test-threads=1 --ignored --nocapture || { log "Integration tests failed"; exit 1; }
log "Integration tests completed successfully"
