#!/usr/bin/env bash
# Exercise the native release binary with local inputs only. jq is a test
# dependency, not a runtime dependency of the packaged program.
set -euo pipefail

if [[ -z "${TARGET:-}" ]]; then
  echo "smoke.sh: TARGET is required" >&2
  exit 1
fi

root="$(cd "$(dirname "$0")/../.." && pwd)"
if [[ "$TARGET" == *windows* ]]; then
  bin="${root}/target/${TARGET}/release/certscan.exe"
else
  bin="${root}/target/${TARGET}/release/certscan"
fi

if [[ ! -f "$bin" ]]; then
  echo "smoke.sh: missing binary: ${bin}" >&2
  exit 1
fi

ver="$(sed -n 's/^version = "\([^"]*\)"/\1/p' "${root}/Cargo.toml" | head -n 1)"
if [[ -z "$ver" ]]; then
  echo "smoke.sh: version not found in Cargo.toml" >&2
  exit 1
fi

out="$("$bin" --version | tr -d '\r')"
if [[ "$out" != "certscan ${ver}" ]]; then
  echo "smoke.sh: unexpected version output: ${out}" >&2
  exit 1
fi

"$bin" --help >/dev/null

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
expect_code() {
  local expected="$1" code=0
  shift
  "$bin" "$@" >"$tmp/stdout" 2>"$tmp/stderr" || code=$?
  if [[ "$code" -ne "$expected" ]]; then
    echo "smoke.sh: expected exit $expected, got $code" >&2
    cat "$tmp/stderr" >&2
    exit 1
  fi
}

expect_code 2 --active "bad host"
[[ ! -s "$tmp/stdout" && -s "$tmp/stderr" ]]
expect_code 2 --active example.com:99999
[[ ! -s "$tmp/stdout" && -s "$tmp/stderr" ]]
# Порт 1 на loopback: отказ в соединении без выхода в сеть. --active — прежний отчёт.
expect_code 3 --active 127.0.0.1:1 --format json
jq -ce '.targets[0].status == "unreachable" and
        (.targets[0].errors | length > 0) and
        .summary.targets_failed == 1' "$tmp/stdout" >/dev/null
args=(--cert "$root/tests/certs/leaf.pem" --host api.example.test
      --ip 192.0.2.27 --port 443
      --only cert_serialNumber,cert_fingerprintSHA1,cert_fingerprintSHA256)
expect_code 0 "${args[@]}" -oj "$tmp/flat.json"
[[ ! -s "$tmp/stdout" ]]
expect_code 0 "${args[@]}" -oJ "$tmp/pretty.json"
[[ ! -s "$tmp/stdout" ]]
expect_code 5 --cert "$root/tests/certs/expired.pem" -o "$tmp/flat.json"

reader="$root/tests/compat/reader.jq"
expected="$(jq -ceS -f "$reader" "$root/tests/compat/golden/flat.json")"
for layout in flat pretty; do
  actual="$(jq -ceS -f "$reader" "$tmp/$layout.json")"
  if [[ "$expected" != "$actual" ]]; then
    echo "smoke.sh: $layout certificate values differ from reference" >&2
    exit 1
  fi
done

expect_code 1 --cert "$root/tests/certs/expired.pem" --at 2026-12-22T00:00:00Z \
  --format json --only cert.validity --no-pem --fail-on HIGH
jq -e '.schema_version == "1.0" and .summary.connections_total == 0 and
       .targets[0].results[0].finding == "expired" and
       .summary.by_severity.CRITICAL == 1' "$tmp/stdout" >/dev/null
echo "smoke.sh: ${TARGET} ok (${out}, flat, grouped, expiry, live and no-clobber)"
