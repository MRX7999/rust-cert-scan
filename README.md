<p align="center">
  <img src="docs/visuals/banner.svg" alt="certscan: a host or certificate file goes in, a JSON report comes out" width="100%">
</p>

<p align="center">
  <a href="https://github.com/MRX7999/rust-cert-scan/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/MRX7999/rust-cert-scan/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="https://github.com/MRX7999/rust-cert-scan/releases/latest"><img alt="Release" src="https://img.shields.io/github/v/release/MRX7999/rust-cert-scan?color=ff9f43"></a>
  <a href="https://github.com/MRX7999/rust-cert-scan/releases"><img alt="Downloads across all releases" src="https://img.shields.io/github/downloads/MRX7999/rust-cert-scan/total?label=downloads%20%2F%20all&color=4fd1c5"></a>
  <a href="https://github.com/MRX7999/rust-cert-scan/releases/latest"><img alt="Latest release downloads" src="https://img.shields.io/github/downloads/MRX7999/rust-cert-scan/latest/total?label=downloads%20%2F%20latest&color=6ca0ff"></a>
  <a href="Cargo.toml"><img alt="Rust 1.96+" src="https://img.shields.io/badge/Rust-1.96%2B-f472b6"></a>
  <a href="LICENSE"><img alt="License: GPL-2.0-only" src="https://img.shields.io/badge/license-GPL--2.0--only-facc15"></a>
</p>

<p align="center">
  <b>Give it a domain, an IP with a port, or a certificate file. Get JSON your testssl.sh readers can parse.</b><br>
  <a href="#quick-start">Quick start</a> · <a href="#speed">Speed</a> · <a href="docs/README.md">User guide</a> · <a href="docs/output.md">JSON reference</a> · <a href="docs/samples/">Sample reports</a>
</p>

<p align="center">
  <img src="docs/visuals/terminal.svg" alt="Findings for example.com: signature algorithm, key size, common name, SAN match, days left and expiry date" width="100%">
</p>

## Quick start

On a Mac with Apple Silicon:

```sh
curl -fsSL https://github.com/MRX7999/rust-cert-scan/releases/download/v0.2.0/certscan-v0.2.0-aarch64-apple-darwin.tar.gz | tar xz
cd certscan-v0.2.0-aarch64-apple-darwin
./certscan example.com
```

| Platform | Download v0.2.0 |
|---|---|
| macOS | [Apple Silicon](https://github.com/MRX7999/rust-cert-scan/releases/download/v0.2.0/certscan-v0.2.0-aarch64-apple-darwin.tar.gz) · [Intel](https://github.com/MRX7999/rust-cert-scan/releases/download/v0.2.0/certscan-v0.2.0-x86_64-apple-darwin.tar.gz) |
| Linux | [x86-64 static (musl)](https://github.com/MRX7999/rust-cert-scan/releases/download/v0.2.0/certscan-v0.2.0-x86_64-unknown-linux-musl.tar.gz) · [x86-64 glibc](https://github.com/MRX7999/rust-cert-scan/releases/download/v0.2.0/certscan-v0.2.0-x86_64-unknown-linux-gnu.tar.gz) · [arm64 glibc](https://github.com/MRX7999/rust-cert-scan/releases/download/v0.2.0/certscan-v0.2.0-aarch64-unknown-linux-gnu.tar.gz) |
| Windows | [x86-64](https://github.com/MRX7999/rust-cert-scan/releases/download/v0.2.0/certscan-v0.2.0-x86_64-pc-windows-msvc.zip) |

Checksums are in [SHA256SUMS](https://github.com/MRX7999/rust-cert-scan/releases/download/v0.2.0/SHA256SUMS). The commands below assume `certscan` is on your PATH.

```sh
certscan example.com                         # domain, port 443
certscan 192.0.2.1:8443                      # IP and port
certscan https://example.com --json-pretty   # URL, grouped JSON
certscan example.com github.com --no-pem     # several targets in one report
certscan --cert leaf.pem                     # local file, no network
```

<details>
<summary><b>Build from source</b></summary>

You need Rust 1.96 or newer.

```sh
git clone https://github.com/MRX7999/rust-cert-scan.git
cd rust-cert-scan
cargo build --release --locked -p cli
./target/release/certscan example.com
```

</details>

## How it works

<p align="center"><img src="docs/visuals/workflow.svg" alt="Target, connect, handshake, inspect, report. Local files start at the inspect step." width="100%"></p>

certscan handles DNS, TCP and TLS itself. It does not start OpenSSL or need a CA bundle. An unreachable host is recorded in the report, and the other targets are still scanned.

## What it checks

| certscan reports | certscan does not do |
|---|---|
| Expiry and start dates | Verify signatures or the chain of trust |
| DNS name or IP match against the SAN | Check revocation |
| Key type and size, signature algorithm, key usage | Audit ciphers and protocol versions |
| Serial number, SHA-1 and SHA-256 fingerprints | Test for vulnerabilities |
| Dates and fingerprints of the other presented certificates | Detect a substituted chain (MITM) |

For the right-hand column, except for MITM detection, use [testssl.sh](https://github.com/testssl/testssl.sh). A `cert_trust` result of `OK` in certscan means only that the name matches.

### Expiry thresholds

<p align="center"><img src="docs/visuals/expiry.svg" alt="Leaf certificates: high below 30 days, medium below 60. Let's Encrypt leaves: high below 15, medium below 30. Other chain certificates: high up to 20 days, medium up to 40." width="100%"></p>

Leaf certificates issued for 10 days or less follow a separate rule: `HIGH` only in the last 24 hours, if they were issued for more than a day.

## Speed

<p align="center"><img src="docs/visuals/speed.svg" alt="Median local report time: certscan takes 3.76 to 4.13 ms, testssl.sh functions with OpenSSL take 77.80 to 316.72 ms" width="100%"></p>

This compares reading local PEM files, extracting the serial number and two fingerprints, and writing JSON. The reference runs the original testssl.sh 3.2.5 functions in a local harness, not the full scanner. **It says nothing about the speed of a network scan.** certscan was timed as a file-only build, before live mode was added to the 0.2.0 release.

<p align="center"><img src="docs/visuals/spread.svg" alt="All 168 measured launches on a logarithmic scale. The certscan and reference groups do not overlap." width="100%"></p>

[Method and reproduction](docs/BENCHMARKS.md) · [Raw timings](benches/certificate/results/2026-12-22-darwin-arm64.json)

## Output formats

| You need | Option | Sample |
|---|---|---|
| Flat testssl.sh array | default, or `-oj FILE` | [flat](docs/samples/testssl-flat.json) |
| testssl.sh JSON grouped by target | `--json-pretty`, or `-oJ FILE` | [grouped](docs/samples/testssl-pretty.json) |
| Full record you can convert later | `--format json` | [native](docs/samples/certscan-1.0.json) · [schema](docs/schema/certscan-1.0.schema.json) |
| One line per target | `--format ndjson-host` | [hosts](docs/samples/hosts.ndjson) |
| One line per event | `--format ndjson-finding` | [events](docs/samples/findings.ndjson) |
| Full live scan | `--preset full --format json` | [local fixture](docs/samples/full-scan-local.json) |

The JSON structure matches testssl.sh. The wording of some findings can differ: see [what was compared](tests/compat/README.md).

The full-scan sample is one local run on 2026-12-23 against `127.0.0.1`, not a public host. See [the JSON reference](docs/output.md#full-live-scan).

Scan once, then convert without reconnecting:

```sh
certscan example.com --format json -o scan.json
certscan --from-json scan.json -oJ grouped.json
```

## Use it in CI

Fail the job when a certificate is close to expiry:

```sh
certscan example.com --only cert.validity --fail-on MEDIUM
```

| Exit code | Meaning |
|---:|---|
| 0 | Finished, nothing at or above `--fail-on` |
| 1 | A finding reached `--fail-on` |
| 2 | Invalid arguments |
| 3 | A target could not be reached or scanned |

The [JSON reference](docs/output.md) lists the remaining codes. `certscan --list-checks` prints every field ID.

## Under the hood

<p align="center"><img src="docs/visuals/architecture.svg" alt="The cli crate passes live targets through engine, net and tls-session to x509-check, then output. Local files go straight to x509-check." width="100%"></p>

<p align="center"><img src="docs/visuals/sizes.svg" alt="Release archives range from 1.11 MB on Apple Silicon to 1.35 MB for Linux musl" width="100%"></p>

<sub>The charts are generated by <code>node docs/visuals/generate.mjs</code>. Timing data comes from the raw benchmark file.</sub>

## Contributing and license

See [Contributing](CONTRIBUTING.md) for the build checks and [Security](SECURITY.md) for private reports. Download badges count release files, including checksums, not unique users.

[GPL-2.0-only](LICENSE). Derived from [testssl.sh](https://github.com/testssl/testssl.sh): [data sources](crates/tls-data/data/SOURCES.md), [copyright notice](crates/tls-data/data/testssl/NOTICE.md).
