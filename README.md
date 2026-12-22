# certscan

[![CI](https://github.com/MRX7999/rust-cert-scan/actions/workflows/ci.yml/badge.svg)](https://github.com/MRX7999/rust-cert-scan/actions/workflows/ci.yml)
[![Downloads across all releases](https://img.shields.io/github/downloads/MRX7999/rust-cert-scan/total?style=flat-square&label=downloads%20%2F%20all&color=007c75)](https://github.com/MRX7999/rust-cert-scan/releases)
[![Latest release downloads](https://img.shields.io/github/downloads/MRX7999/rust-cert-scan/latest/total?style=flat-square&label=downloads%20%2F%20latest&color=2363a1)](https://github.com/MRX7999/rust-cert-scan/releases/latest)
[![Rust 1.96+](https://img.shields.io/badge/Rust-1.96%2B-923d21?style=flat-square)](Cargo.toml)
[![License: GPL-2.0-only](https://img.shields.io/badge/license-GPL--2.0--only-414754?style=flat-square)](LICENSE)

Inspect a certificate before you deploy it. **certscan** reads a local PEM chain or DER file — or fetches the certificate a live endpoint presents — checks its dates and optional DNS or IP identity, and produces JSON your existing [testssl.sh](https://github.com/testssl/testssl.sh/releases/tag/v3.2.5) readers can consume.

One Rust binary. Give it a target and it does the rest itself: resolves the name, opens the connection, completes the TLS handshake and reports the presented chain. No external OpenSSL process, no terminal colors. Keep the native report to answer new questions about the same run without reconnecting.

[User guide](docs/README.md) · [JSON reference](docs/output.md) · [Sample reports](docs/samples/) · [Benchmarks](docs/BENCHMARKS.md) · [Releases](https://github.com/MRX7999/rust-cert-scan/releases)

## Try it

This guide covers **0.2.0**. Build from a checkout containing these changes with Rust 1.96 or newer. The [older v0.1.0 archives](https://github.com/MRX7999/rust-cert-scan/releases/tag/v0.1.0) only print help and version information.

```sh
cargo build --release --locked -p cli
./target/release/certscan example.com --only cert_trust,cert_notAfter --pretty
```

The default output is a flat array. Give a domain, an IP, `host:port` or an `https://` URL; the port defaults to 443 and everything else — resolution, connection, TLS handshake, certificate extraction — happens by itself.

```json
[
  {"id":"service","ip":"example.com/104.20.23.154","port":"443","severity":"INFO","finding":"https"},
  {"id":"cert_trust","ip":"example.com/104.20.23.154","port":"443","severity":"OK","finding":"example.com matches SAN; chain not verified"},
  {"id":"cert_notAfter","ip":"example.com/104.20.23.154","port":"443","severity":"OK","finding":"2027-02-22 23:53"},
  {"id":"scanTime","ip":"example.com/104.20.23.154","port":"443","severity":"INFO","finding":"1"}
]
```

The same catalog of certificate fields works for local files. The synthetic certificate included in this repository never needs a network connection:

```sh
./target/release/certscan --cert tests/certs/leaf.pem \
  --check-name api.example.test --ip 192.0.2.27 --port 443 \
  --at 2026-12-22T00:00:00Z --only cert_trust,cert_notAfter --pretty
```

A matching name is not a trusted chain. This version captures the certificate the endpoint presents, but does not build a path to a trusted root, verify signatures, or check revocation. A live report shows what the service presented, including the risk that an active interceptor (MITM) substituted its own chain.

## Choose an output

| Need | Option | Example |
|---|---|---|
| A flat testssl.sh array | Default, `--json` or `-oj FILE` | [Flat JSON](docs/samples/testssl-flat.json) |
| Findings grouped by target and section | `--json-pretty` or `-oJ FILE` | [Grouped JSON](docs/samples/testssl-pretty.json) |
| A replayable record with raw fields, times and totals | `--format json` | [Native 1.0](docs/samples/certscan-1.0.json) · [Schema](docs/schema/certscan-1.0.schema.json) |
| A JSON line per certificate file | `--format ndjson-host` | [Hosts](docs/samples/hosts.ndjson) |
| A JSON line per event | `--format ndjson-finding` | [Events](docs/samples/findings.ndjson) |

`--pretty` changes whitespace. `--json-pretty` changes the document structure. See [what matches the original](tests/compat/README.md) for the exact comparison and its limits.

## Save once, render twice

The commands below assume `certscan` is on your PATH. From an extracted 0.2.0 archive, use `./certscan` or `.\certscan.exe` instead. Output files must be new.

```sh
certscan --cert tests/certs/leaf.pem --cert tests/certs/expired.pem \
  --no-pem --format json -o inventory.json
certscan --from-json inventory.json -oJ grouped.json
certscan --from-json inventory.json --format ndjson-finding -o events.ndjson
```

For a deployment check, select only the fields that matter and set an exit threshold. The following example writes a complete report and returns **1** because the fixture is expired. Without `--fail-on`, a completed report returns 0 regardless of its findings.

```sh
certscan --cert tests/certs/expired.pem --at 2026-12-22T00:00:00Z \
  --only cert.validity --fail-on HIGH
```

Run `certscan --list-checks` to discover all field IDs. Use `--no-pem` when the report should not contain the public certificate bodies. Names and fingerprints are still present unless you filter them out.

## How fast is the offline path?

Time to open local PEM files, extract the serial number and both fingerprints, and write a new JSON file on an Apple M3 Pro. Each cell is the median of 21 launches, including process startup.

| Files | Layout | certscan 0.2.0 | testssl.sh 3.2.5 functions + OpenSSL | Time ratio |
|---:|---|---:|---:|---:|
| 1 | Flat | 3.76 ms | 77.80 ms | 20.7× |
| 1 | Grouped | 4.04 ms | 115.74 ms | 28.7× |
| 3 | Flat | 3.88 ms | 203.13 ms | 52.4× |
| 3 | Grouped | 4.13 ms | 316.72 ms | 76.6× |

The reference runs the original certificate extraction and JSON functions in a local harness, not the full scanner. **These ratios do not measure network or TLS scan speed.** Every pair was checked for matching output. [Method, p95 and reproduction](docs/BENCHMARKS.md) · [Raw timings](benches/certificate/results/2026-12-22-darwin-arm64.json)

## Distribution and development

The release workflow targets Linux (x86-64 glibc and musl, arm64 glibc), macOS (Apple Silicon and Intel) and Windows (x86-64). Check `certscan --version` before using a downloaded archive. The badges count GitHub release asset downloads, including checksums, not installations or unique users.

For build verification, see [Contributing](CONTRIBUTING.md). Report sensitive issues using the [security policy](SECURITY.md). The [user guide](docs/README.md) distinguishes what ships in this binary from the longer-term workspace design.

Licensed under [GPL-2.0-only](LICENSE). This project is derived from [testssl.sh](https://github.com/testssl/testssl.sh). The source tree records the [upstream data](crates/tls-data/data/SOURCES.md) and [copyright notice](crates/tls-data/data/testssl/NOTICE.md). Binary archives include `THIRD-PARTY-NOTICES.txt` for the selected platform.
