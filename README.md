<p align="center">
  <img src="docs/visuals/banner.svg" alt="certscan: a host in, a testssl.sh-layout report out" width="100%">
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
  <b>Name a host. Get a testssl.sh 3.2.5 report, without the exploit probes.</b><br>
  <a href="#quick-start">Quick start</a> · <a href="#what-it-checks">What it checks</a> · <a href="#compared-with-testsslsh">Comparison</a> · <a href="#certificate-report">Certificate report</a> · <a href="docs/README.md">User guide</a>
</p>

<p align="center">
  <img src="docs/visuals/terminal.svg" alt="Selected certscan findings from the recorded run against a local TLS server: TLS 1.2 and 1.3 offered, grade A+" width="100%">
</p>

The published [v0.3.0](https://github.com/MRX7999/rust-cert-scan/releases/tag/v0.3.0) archive is the certificate scanner only. `certscan example.com` from that tarball writes the old certificate report. The analyzer described below is this tree: build it from source. It is not in the v0.3.0 download.

## Quick start

```sh
git clone https://github.com/MRX7999/rust-cert-scan.git
cd rust-cert-scan
cargo build --release --locked -p cli
./target/release/certscan example.com
```

| You want | Command |
|---|---|
| Analyzer, default sections | `certscan example.com` |
| One section | `certscan -p example.com` |
| testssl.sh JSON file | `certscan --jsonfile report.json example.com` |
| Pretty JSON, CSV, HTML, log | `--jsonfile-pretty`, `--csvfile`, `--htmlfile`, `--logfile` |
| Yesterday's certificate report | `certscan --active example.com` |
| Local file, no socket | `certscan --cert leaf.pem` |

`--cert`, `--from-json` and `--list-checks` stay on the certificate report even without `--active`. Heartbleed, CCS, Ticketbleed and ROBOT are not sent in either mode.

<details>
<summary><b>v0.3.0 downloads are the certificate scanner</b></summary>

Those archives do not contain the analyzer. On that binary, `certscan example.com` is the certificate report, and `--active` does not exist.

| Platform | Download v0.3.0 |
|---|---|
| macOS | [Apple Silicon](https://github.com/MRX7999/rust-cert-scan/releases/download/v0.3.0/certscan-v0.3.0-aarch64-apple-darwin.tar.gz) · [Intel](https://github.com/MRX7999/rust-cert-scan/releases/download/v0.3.0/certscan-v0.3.0-x86_64-apple-darwin.tar.gz) |
| Linux | [x86-64 static (musl)](https://github.com/MRX7999/rust-cert-scan/releases/download/v0.3.0/certscan-v0.3.0-x86_64-unknown-linux-musl.tar.gz) · [x86-64 glibc](https://github.com/MRX7999/rust-cert-scan/releases/download/v0.3.0/certscan-v0.3.0-x86_64-unknown-linux-gnu.tar.gz) · [arm64 glibc](https://github.com/MRX7999/rust-cert-scan/releases/download/v0.3.0/certscan-v0.3.0-aarch64-unknown-linux-gnu.tar.gz) |
| Windows | [x86-64](https://github.com/MRX7999/rust-cert-scan/releases/download/v0.3.0/certscan-v0.3.0-x86_64-pc-windows-msvc.zip) |

Checksums are in [SHA256SUMS](https://github.com/MRX7999/rust-cert-scan/releases/download/v0.3.0/SHA256SUMS). Download badges count release files, including checksums, not unique users.

</details>

## How it works

<p align="center"><img src="docs/visuals/workflow.svg" alt="Analyzer path: URI, resolve, probe, assess, write. --cert and --active never enter this path." width="100%"></p>

A host without `--active` is resolved, probed with the builtin TLS stack, and written in the testssl.sh file layout. There is no OpenSSL process. `--active` keeps the previous certificate scanner: DNS, one handshake, the presented chain, and the certscan JSON schema.

## What it checks

<p align="center"><img src="docs/visuals/coverage.svg" alt="Analyzer coverage against testssl.sh 3.2.5 sections. Four exploit probes are not sent." width="100%"></p>

The section names match testssl.sh 3.2.5. Most findings do too, but the reports are not byte-identical. The [comparison](#compared-with-testsslsh) lists what differs on three local servers.

| In the analyzer | Not in either mode |
|---|---|
| Protocols, cipher lists, server preferences, forward secrecy | Heartbleed |
| Server defaults, HTTP headers, cipher tests | CCS injection |
| 14 vulnerability checks, client simulation, GREASE, rating | Ticketbleed, ROBOT |

<details>
<summary><b>Honest gaps</b></summary>

- No OpenSSL. Pretty JSON `version` is `3.2.5 layout, certscan <version>`. `openssl` is `none (certscan builtin TLS, no OpenSSL)`. `at` is `<hostname>:builtin`.
- `--active` is the old certificate report. It does not enable the four probes.
- A finished scan under one second is reported as `1s`, so it is not labeled "Scan interrupted". testssl.sh writes that warning when `SCAN_TIME` is 0.
- Banner times and automatic file names use UTC, not local time.
- Reverse DNS uses `getent hosts` when it is installed. Otherwise the field is empty. `--nodns none` writes `(instructed to skip DNS queries)`. `--nodns min` skips the reverse lookup.
- `--mx` and `--ip=proxy` are refused. `--mtls` is parsed, but the client certificate is not loaded, so the run is refused.
- `--parallel` is accepted. Targets from `--file` are still scanned one at a time. Checks inside one target already overlap.
- The `cert` finding in JSON holds a literal `\n` where testssl.sh has a line break. Replace it before you parse the PEM.
- Winshock does not read a port-80 banner for `Microsoft-HTTPAPI/2.0`.
- HTML is the testssl.sh header and footer plus escaped terminal text, not the colored tee of a color run.
- Grade caps and a few finding texts differ. The analyzer adds `rating_note`. `--ids-friendly` disables rating in both tools.
- The analyzer exit code is not the sum of section codes. A written report returns 0, including when the host was down. DNS failure is 247.

</details>

## Compared with testssl.sh

Both tools scanned the same three local TLS servers on 25 December 2026. Severities agreed on every shared finding, and the grades were the same.

<p align="center"><img src="docs/visuals/analyzer-match.svg" alt="Identical findings: 147 on modern, 142 on tls13-only, 196 on legacy. No severity differences." width="100%"></p>

<p align="center"><img src="docs/visuals/analyzer-speed.svg" alt="Median full scan: certscan 0.11, 0.13 and 0.19 s; testssl.sh 93, 78 and 223 s. Logarithmic scale." width="100%"></p>

| Server | certscan | testssl.sh 3.2.5 | Identical findings | Text differs | Only testssl.sh | Grade, both |
|---|---:|---:|---:|---:|---:|---|
| TLS 1.2 and 1.3 | 0.11 s | 93 s | 147 | 4 | 5 | A+ |
| TLS 1.3 only | 0.13 s | 78 s | 142 | 2 | 5 | A+ |
| TLS 1.0 to 1.3, legacy suites | 0.19 s | 223 s | 196 | 20 | 5 | T |

Times are medians of three runs over loopback on a busy laptop. Expect a smaller gap over a real network. The five findings that only testssl.sh writes are Heartbleed, CCS, Ticketbleed, ROBOT and a warning about its local OpenSSL.

[Every difference, limits and how to reproduce](docs/ANALYZER-COMPARISON.md) · [Raw results](benches/analyzer/results/2026-12-25-darwin-arm64.json)

## Output

| You need | Flag |
|---|---|
| Terminal | default |
| Flat JSON array | `--json`, `--jsonfile FILE`, `-oj FILE` |
| Grouped JSON | `--json-pretty`, `--jsonfile-pretty FILE`, `-oJ FILE` |
| CSV | `--csv`, `--csvfile FILE` |
| HTML | `--html`, `--htmlfile FILE` |
| Log | `--log`, `--logfile FILE` |

Automatic names look like `<prefix><node>_p<port>-<UTC stamp>.<ext>`. A non-empty destination is fatal unless `--overwrite`. `--append` drops the header.

<details>
<summary><b>Analyzer exit codes</b></summary>

| Code | Meaning |
|---:|---|
| 0 | Help, banner, or a report that was written. A down host still returns 0 after the report. |
| 254 | Bad arguments, missing URI, `--mx`, `--ip=proxy`, or `--mtls` |
| 253 | Output file could not be created, or it already exists without `--overwrite` |
| 252 | `--file` could not be read or parsed |
| 247 | DNS lookup failed |
| 246 | Defined, not returned. A failed connect still finishes the report and returns 0. |
| 244 | Runtime could not start |

Certificate-report codes are in the next section. A flag that belongs only to that report, used without `--active`, exits 2 and tells you to add `--active`.

</details>

## Certificate report

<p align="center"><img src="docs/visuals/expiry.svg" alt="Leaf certificates: high below 30 days, medium below 60. Let's Encrypt leaves: high below 15, medium below 30. Other chain certificates: high up to 20 days, medium up to 40." width="100%"></p>

`certscan --active example.com` is the scanner from v0.3.0: expiry, SAN match, key type, serial, fingerprints. It does not verify the chain of trust, check revocation, or audit ciphers. A `cert_trust` result of `OK` means the name matches.

```sh
certscan --active example.com --format json
certscan --active example.com --only cert.validity --fail-on MEDIUM
certscan --cert leaf.pem --check-name api.example.test
certscan --from-json scan.json -oJ grouped.json
```

| Exit code | Meaning |
|---:|---|
| 0 | Finished, nothing at or above `--fail-on` |
| 1 | A finding reached `--fail-on` |
| 2 | Invalid arguments |
| 3 | A target could not be reached or scanned |
| 4 | Bad input |
| 5 | Output file could not be written |
| 130 | Interrupted |

The [JSON reference](docs/output.md) describes this schema. Samples live in [docs/samples](docs/samples/).

## Local file speed

<p align="center"><img src="docs/visuals/speed.svg" alt="Median local report time: certscan takes 3.76 to 4.13 ms, testssl.sh functions with OpenSSL take 77.80 to 316.72 ms" width="100%"></p>

This compares reading local PEM files, extracting the serial and two fingerprints, and writing JSON. The analyzer's scan times are in [the comparison above](#compared-with-testsslsh).

<p align="center"><img src="docs/visuals/spread.svg" alt="All 168 measured launches on a logarithmic scale. The certscan and reference groups do not overlap." width="100%"></p>

[Method](docs/BENCHMARKS.md) · [Raw timings](benches/certificate/results/2026-12-22-darwin-arm64.json)

## Under the hood

<p align="center"><img src="docs/visuals/architecture.svg" alt="Two paths: the analyzer, or the certificate report behind --active." width="100%"></p>

<p align="center"><img src="docs/visuals/sizes.svg" alt="Release archives range from 1.11 MB on Apple Silicon to 1.35 MB for Linux musl" width="100%"></p>

The size chart is the v0.2.0 archives. The charts are generated by `node docs/visuals/generate.mjs`. Timing data and the terminal rows come from the raw benchmark files.

<details>
<summary><b>Where the comparison stands</b></summary>

The 2026-12-22 audit in [docs/TESTSSL-PARITY.md](docs/TESTSSL-PARITY.md) was not re-run. It describes what was missing then. The current analyzer was compared with testssl.sh on [three local servers](docs/ANALYZER-COMPARISON.md). SSLv2, SSLv3, STARTTLS, client certificates and vulnerable servers were not part of that comparison.

</details>

## Contributing and license

See [Contributing](CONTRIBUTING.md) for the build checks and [Security](SECURITY.md) for private reports.

[GPL-2.0-only](LICENSE). Derived from [testssl.sh](https://github.com/testssl/testssl.sh): [data sources](crates/tls-data/data/SOURCES.md), [copyright notice](crates/tls-data/data/testssl/NOTICE.md).
