#!/usr/bin/env bash
# Generates the Kotlin and Swift UniFFI bindings from the zmanager-ffi UDL.
#
# Used by:
#   - scripts/regenerate-bindings.sh — writes into the zmanager-mobile repo
#   - CI (.github/workflows/regenerate-uniffi-bindings.yml) — writes into
#     crates/zmanager-ffi/bindings/
#
# Set REGEN_KOTLIN_DIR and REGEN_SWIFT_DIR to the output directories:
#   - Kotlin: the java source root (the package path from uniffi.toml is
#     appended, e.g. org/tzap/zmanager/mobile/bridge/generated/)
#   - Swift:  the directory that receives the generated module files directly
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CRATE_DIR="$ROOT/crates/zmanager-ffi"
UDL_FILE="$CRATE_DIR/src/zmanager_ffi.udl"
CONFIG_FILE="$CRATE_DIR/uniffi/uniffi.toml"

REGEN_KOTLIN_DIR="${REGEN_KOTLIN_DIR:-}"
REGEN_SWIFT_DIR="${REGEN_SWIFT_DIR:-}"
if [[ -z "$REGEN_KOTLIN_DIR" || -z "$REGEN_SWIFT_DIR" ]]; then
  echo "usage: REGEN_KOTLIN_DIR=<java-root> REGEN_SWIFT_DIR=<swift-dir> $0" >&2
  exit 1
fi

mkdir -p "$REGEN_KOTLIN_DIR" "$REGEN_SWIFT_DIR"
# Resolve to absolute paths: uniffi-bindgen applies --out-dir relative to the
# current directory, and the generation below runs from inside the crate.
REGEN_KOTLIN_DIR="$(cd "$REGEN_KOTLIN_DIR" && pwd)"
REGEN_SWIFT_DIR="$(cd "$REGEN_SWIFT_DIR" && pwd)"

(
  cd "$CRATE_DIR"
  cargo run --bin uniffi-bindgen generate \
    --language kotlin \
    --out-dir "$REGEN_KOTLIN_DIR" \
    --config "$CONFIG_FILE" \
    --no-format \
    "$UDL_FILE"
  cargo run --bin uniffi-bindgen generate \
    --language swift \
    --out-dir "$REGEN_SWIFT_DIR" \
    --no-format \
    "$UDL_FILE"
)

# UniFFI's no-format output includes trailing spaces in some generated lines.
# Keep checked-in root and consumer bindings byte-stable and `git diff --check`
# clean without changing generated semantics.
python3 - "$REGEN_KOTLIN_DIR" "$REGEN_SWIFT_DIR" <<'PY'
from pathlib import Path
import sys

for root in map(Path, sys.argv[1:]):
    for suffix in (".kt", ".swift", ".h"):
        for path in root.rglob(f"*{suffix}"):
            lines = path.read_text(encoding="utf-8").splitlines(keepends=True)
            normalized = []
            for line in lines:
                body = line.rstrip("\r\n")
                ending = line[len(body):]
                normalized.append(body.rstrip(" \t") + ending)
            path.write_text("".join(normalized), encoding="utf-8")
PY

echo "Kotlin bindings: $REGEN_KOTLIN_DIR"
echo "Swift bindings: $REGEN_SWIFT_DIR"
