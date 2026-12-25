#!/usr/bin/env bash
# Package a release binary built with:
#   cargo build --release --locked -p cli --target "$TARGET"
#
# Required: TARGET
# Optional: REF_NAME (tag, or a 40-character commit sha which is shortened)
# Writes dist/<archive> and dist/<archive>.sha256 at the repository root.
set -euo pipefail

if [[ -z "${TARGET:-}" ]]; then
  echo "package.sh: TARGET is required" >&2
  exit 1
fi

root="$(cd "$(dirname "$0")/../.." && pwd)"
label="${REF_NAME:-dev}"
if [[ "$label" =~ ^[0-9a-fA-F]{40}$ ]]; then
  label="${label:0:12}"
fi
# Tags and branch names may contain slashes. Archive names must not.
label="${label//\//-}"

name="certscan-${label}-${TARGET}"
if [[ "$TARGET" == *windows* ]]; then
  bin="certscan.exe"
  archive="${name}.zip"
else
  bin="certscan"
  archive="${name}.tar.gz"
fi

src="${root}/target/${TARGET}/release/${bin}"
if [[ ! -f "$src" ]]; then
  echo "package.sh: missing binary: ${src}" >&2
  exit 1
fi

files=(
  LICENSE README.md SECURITY.md CONTRIBUTING.md
  crates/x509-check/README.md crates/tls-data/data/SOURCES.md
  crates/tls-data/data/testssl/NOTICE.md
  docs/README.md docs/output.md docs/BENCHMARKS.md
  docs/visuals/banner.svg docs/visuals/workflow.svg docs/visuals/terminal.svg
  docs/visuals/speed.svg docs/visuals/spread.svg docs/visuals/expiry.svg
  docs/visuals/sizes.svg docs/visuals/architecture.svg docs/visuals/coverage.svg
  docs/visuals/analyzer-speed.svg docs/visuals/analyzer-match.svg
  docs/schema/certscan-1.0.schema.json
  docs/samples/certscan-1.0.json docs/samples/testssl-flat.json
  docs/samples/testssl-pretty.json docs/samples/hosts.ndjson docs/samples/findings.ndjson
  tests/certs/leaf.pem tests/certs/rsa.pem tests/certs/expired.pem
  tests/compat/golden/flat.json tests/compat/golden/pretty.json
  tests/compat/reader.jq tests/compat/README.md tests/compat/driver.bash
  benches/certificate/compare.mjs
  benches/certificate/results/2026-12-22-darwin-arm64.json
  docs/ANALYZER-COMPARISON.md benches/analyzer/compare.mjs
  benches/analyzer/results/2026-12-25-darwin-arm64.json
)
for required in "${files[@]}"; do
  if [[ ! -f "${root}/${required}" ]]; then
    echo "package.sh: missing ${required}" >&2
    exit 1
  fi
done
notice="${root}/crates/tls-data/data/testssl/NOTICE.md"
if [[ ! -f "$notice" ]]; then
  echo "package.sh: missing ${notice}" >&2
  exit 1
fi

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
mkdir -p "${stage}/${name}" "${root}/dist"
cp "$src" "${stage}/${name}/"
for item in "${files[@]}"; do
  mkdir -p "${stage}/${name}/$(dirname "$item")"
  cp "${root}/$item" "${stage}/${name}/$item"
done
cp "$notice" "${stage}/${name}/NOTICE-testssl.md"
node "$root/.github/scripts/notices.mjs" "$TARGET" > "$stage/$name/THIRD-PARTY-NOTICES.txt"

(
  cd "$stage"
  if [[ "$archive" == *.zip ]]; then
    if command -v 7z >/dev/null 2>&1; then
      7z a -tzip "${root}/dist/${archive}" "$name" >/dev/null
    else
      python3 - "$name" "${root}/dist/${archive}" <<'PY'
import os
import sys
import zipfile

name, archive = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
    for dirpath, _, files in os.walk(name):
        for filename in files:
            path = os.path.join(dirpath, filename)
            zf.write(path)
PY
    fi
  else
    COPYFILE_DISABLE=1 tar -czf "${root}/dist/${archive}" "$name"
  fi
)

(
  cd "${root}/dist"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$archive" > "${archive}.sha256"
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$archive" > "${archive}.sha256"
  else
    echo "package.sh: need sha256sum or shasum" >&2
    exit 1
  fi
  ls -l "$archive" "${archive}.sha256"
)
