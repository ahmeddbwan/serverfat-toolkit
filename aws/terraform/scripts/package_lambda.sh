#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TF_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
LAMBDA_SRC="$(cd "$TF_DIR/../lambda/serverfat_delivery" && pwd)"
OUT_ZIP="$TF_DIR/build/serverfat_delivery_lambda.zip"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$TF_DIR/build"
cp -a "$LAMBDA_SRC" "$WORK_DIR/serverfat_delivery"

if [[ "${1:-}" == "--with-cryptography" ]]; then
  pip3 install \
    --platform manylinux2014_x86_64 \
    --implementation cp \
    --python-version 3.12 \
    --only-binary=:all: \
    --target "$WORK_DIR" \
    "cryptography>=41.0,<44"
fi

rm -f "$OUT_ZIP"
if command -v zip >/dev/null 2>&1; then
  (cd "$WORK_DIR" && zip -qr "$OUT_ZIP" .)
else
  python3 - "$WORK_DIR" "$OUT_ZIP" <<'PY'
import os, sys, zipfile
src, out_zip = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for root, _, files in os.walk(src):
        for name in sorted(files):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, src)
            zf.write(full, rel)
PY
fi
echo "[package_lambda] Built $OUT_ZIP"

