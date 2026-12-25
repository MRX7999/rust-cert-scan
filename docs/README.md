# Using certscan

Two commands share one binary.

A host without `--active` is the testssl.sh 3.2.5 analyzer: protocols, ciphers, headers, 14 vulnerability checks, client simulation, GREASE and a rating. Heartbleed, CCS, Ticketbleed and ROBOT are not sent. The published v0.3.0 archive does not contain this path. Build from source. See the [README](../README.md#what-it-checks) for the gaps, including the ones that are not byte-identical to testssl.sh.

`--active`, `--cert`, `--from-json` and `--list-checks` stay on the certificate report: which certificate is this, when is it valid, and does a given name appear in its SAN. That report does not verify the chain of trust.

[Quick start](../README.md#quick-start) · [Output reference](output.md) · [Analyzer comparison](ANALYZER-COMPARISON.md) · [Offline comparison](BENCHMARKS.md) · [Security](../SECURITY.md)

## Get a working binary

From this checkout, use Rust 1.96 or newer. The lockfile pins the dependency versions. On the first build Cargo may need to download dependencies. The installed program needs no OpenSSL, CA bundle, Bash or Node.js. `--cert` needs no network. A host, with or without `--active`, connects to the endpoint you name. The published v0.3.0 archive is the certificate scanner only.

```sh
cargo build --release --locked -p cli
./target/release/certscan --version
./target/release/certscan --help
```

Use `target\release\certscan.exe` on Windows. The remaining commands assume the binary is on your PATH. In a binary archive, use `./certscan` from the extracted directory or `.\certscan.exe` in PowerShell.

A [GitHub Release](https://github.com/MRX7999/rust-cert-scan/releases) archive of v0.3.0 runs the certificate commands below, not the analyzer. v0.1.0 only prints help and version. Compare the archive with the published checksum before extracting it. For example, from a directory containing just a macOS archive and its matching sidecar:

```sh
shasum -a 256 -c ./*.sha256
```

On Linux use `sha256sum -c ./*.sha256`. In PowerShell, compare `Get-FileHash -Algorithm SHA256 .\*.zip` with the digest in the matching `.sha256`. A digest confirms file integrity, not the publisher's identity.

## Run the analyzer

The URI comes last. A name, an IP, `host:port`, `[ipv6]:port` or an `https://` URL are accepted.

```sh
certscan example.com
certscan -p -s example.com:8443
certscan --jsonfile report.json --csvfile report.csv example.com
certscan --nodns min --severity LOW example.com
```

| Flag | Effect |
|---|---|
| `-p -s -P -f -S -h -U -c -g -9` | One section, or the full set with `-9` |
| `-e -E -x CIPHER` | Each cipher, per protocol, or one cipher |
| `-t PROTO` | STARTTLS. Protocols include smtp, imap, ftp, xmpp, postgres, mysql |
| `--jsonfile` `--csvfile` `--htmlfile` `--logfile` | testssl.sh file layouts |
| `--connect-timeout N` `--openssl-timeout N` | Connect and read timeouts, in seconds |
| `--ip ADDR` `--nodns min\|none` | Pin an address, or skip reverse DNS |

`--mx` and `--ip=proxy` are refused. `--mtls` is parsed and then refused, because the client certificate is not loaded. `--parallel` does not scan `--file` targets concurrently.

A written report exits 0, even if the host was down. DNS failure is 247. Bad arguments are 254. An existing output file is 253 unless `--overwrite`. These are not the certificate-report codes below.

## Read certificates

| Input | Interpretation |
|---|---|
| `--cert leaf.pem` | One PEM certificate or several blocks in leaf-first order |
| `--cert leaf.der` | One binary DER certificate, with no trailing data |
| `--cert -` | Read the same formats from standard input, once |
| `--cert first.pem --cert second.pem` | Two independent targets in argument order, even if a file is repeated |
| `--from-json inventory.json` | Reformat a saved **native** certscan 1.0 report. Use `-` for stdin |

Do not mix `--cert`, `--from-json` and live targets. Raw testssl.sh JSON, NDJSON, private keys and PKCS#12 files are not supported inputs. A PEM file with a private key or stray text is rejected in full, not partially read.

```sh
# Read from stdin, include the names but omit PEM bodies.
certscan --cert - --no-pem --format json < tests/certs/leaf.pem

# Preserve the order of files; emit one compact JSON object per file.
certscan --cert tests/certs/leaf.pem --cert tests/certs/rsa.pem \
  --only cert.serial,cert.sha256 --format ndjson-host

# Treat two PEM blocks as one input. This demonstrates ordering, not a trusted chain.
cat tests/certs/leaf.pem tests/certs/rsa.pem | \
  certscan --cert - --no-pem --json-pretty
```

The program treats the first block as the leaf. Additional blocks stay in the order supplied and are numbered from 1. It does not reorder them, establish issuer relationships or retrieve missing certificates.

## Scan a live endpoint

These commands are the certificate report. They need `--active`. Without it, the same host is the analyzer, and `--format`, `--timeout`, `--check-name` and `--fail-on` are rejected.

Give certscan a target and it does the rest itself: it resolves the name, opens a TCP connection, completes the TLS handshake and reports the certificate chain the endpoint presented — leaf first, in the order received. No separate OpenSSL, no CA bundle.

| Target | Interpretation |
|---|---|
| `example.com` | DNS name, port 443 |
| `example.com:8443` | DNS name with an explicit port |
| `192.0.2.1` or `192.0.2.1:8443` | IPv4 literal; no SNI is sent (RFC 6066) |
| `[2001:db8::1]:8443` | IPv6 literal, bracketed when a port is given |
| `https://example.com/path?q=1` | URL form; the scheme must be `https`, the path is ignored |

```sh
# One page of facts about the live chain.
certscan --active example.com --json-pretty

# Several targets in one report; the exit code reflects every target.
certscan --active example.com github.com:443 93.184.216.34 --no-pem

# Name the checked identity explicitly; otherwise it defaults to the target itself.
certscan --active example.com --check-name www.example.com --only cert_trust

# Slower networks or busy endpoints.
certscan --active 192.0.2.1:9443 --timeout 30 --format json
```

A recorded `--preset full` document, taken from a local listener rather than a public host, is in the [JSON reference](output.md#full-live-scan).

Details worth knowing:

- `--timeout SECONDS` (default 10, range 1-300) covers name resolution, each connect attempt and the whole TLS handshake per target.
- A target that does not resolve or connect is reported as `unreachable`; one that connects but fails the TLS handshake is `not_tls`. Both set exit code 3, and the error text names the failure class (for example `connection refused`).
- Up to 256 targets per invocation, scanned one at a time in argument order. Network ranges (`192.0.2.0/24`) are refused: give one host per argument.
- The name check (`cert_trust`) defaults to the target's own host name or IP, so every live report includes it. `--check-name` overrides the default.
- The presented chain is recorded as an observation. Signatures, chain of trust and revocation are not verified, and an active interceptor (MITM) can substitute a different chain.

## Choose the question

### Does the leaf cover this name?

```sh
certscan --cert tests/certs/leaf.pem --check-name worker.svc.example.test \
  --only cert_trust,cert_subjectAltName --fail-on HIGH
```

`--check-name` uses WebPKI to match a DNS name or an IP address against the **leaf SAN**. Use ASCII or punycode for DNS names and an unbracketed literal for IPv6. For this fixture, `*.svc.example.test` matches `worker.svc.example.test` but not `a.b.svc.example.test`. A Common Name is displayed as data, not used as a fallback for identity.

No name comparison occurs unless requested. A mismatch is `HIGH`. A match is `OK` for the name alone, and native `raw.chain_verified` remains `null`. The compatibility ID is `cert_trust` for the hostname row; it does not assert CA trust.

### Is the certificate current at deployment time?

```sh
certscan --cert tests/certs/leaf.pem --at 2029-12-15T00:00:00Z \
  --only cert.validity --fail-on HIGH
```

The fixture expires on 2030-01-01 at 00:00 UTC, so this run reports `HIGH` and exits 1. `--at` accepts an RFC 3339 timestamp with a time zone. It fixes the assessment time for every file in that invocation. It does not change the actual run timestamps or UUID.

| Time window | Leaf assessment |
|---|---|
| Before `notBefore` | `HIGH`, not yet valid |
| At or after `notAfter` | `CRITICAL`, expired |
| Less than 30 days remaining | `HIGH` |
| At least 30 but less than 60 days | `MEDIUM` |
| At least 60 days remaining | `OK` |

There are two exceptions for current leaves. For issuer organizations beginning with `Let's Encrypt`, the 30/60-day cutoffs are 15/30 days. For lifetimes up to ten days, only a remaining lifetime under 24 hours triggers `HIGH`, and only if the full lifetime exceeds 24 hours. These are display policies, not proof of issuer identity. Additional PEM blocks use separate 20/40-day thresholds. See [field semantics](output.md#certificate-fields).

### Which fields should reach the report?

Use `certscan --list-checks` to print the catalog as JSON. `--only` accepts a comma-separated list of native IDs, compatibility IDs, or both. The output keeps catalog order. Duplicate selections do not duplicate rows. Use the unnumbered ID for all additional certificates.

```sh
certscan --cert tests/certs/leaf.pem --only cert.serial,cert_fingerprintSHA256
certscan --cert tests/certs/leaf.pem --no-pem --format json --pretty
```

`--no-pem` excludes public PEM bodies, not names, key metadata or fingerprints. Combining it with an explicit PEM selection is an error. If a filter selects nothing applicable to a file, the entire invocation fails. `--fail-on` tests **only returned assessments**. For an expiry gate, select `cert.validity`, not just the fingerprint.

### How are labels assigned?

`--host`, `--ip` and `--port` apply to every input as display values. They do not open a socket, change the certificate, or trigger a name check. The host label defaults to the explicitly checked name, then to the file basename or `stdin`. The IP defaults to the empty string and the port to 0.

## Write and replay

```sh
certscan --cert tests/certs/leaf.pem --format json --no-pem -o run.json
certscan --from-json run.json --jsonfile flat.json
certscan --from-json run.json --jsonfile-pretty grouped.json
certscan --from-json run.json --format ndjson-finding
```

The first command stores the native record. The rest reformat the saved observations without reopening the certificate or recalculating its age. Import checks the schema version and required structure, preserves known provenance fields, normalizes unassessed severities and recomputes totals. It is not a lossless editor for unfamiliar extension fields. Certificate options including `--no-pem` and `--at` are rejected on replay.

Without `-o` the report goes to stdout. An explicit output of `-` also means stdout. Diagnostics go to stderr. For a new file, certscan writes a temporary file in the destination directory, flushes it and publishes it without replacing an existing path. The destination directory must already exist.

## Exit codes and limits

| Code | Meaning |
|---:|---|
| 0 | Complete report, threshold not reached or disabled; also version, help and catalog |
| 1 | At least one returned assessment met `--fail-on`; the report was written |
| 2 | Invalid argument, incompatible options, unknown field, or positional host |
| 3 | Saved report is partial, has target errors, or contains an error, untested or budget-skipped result |
| 4 | Unreadable, malformed, oversized or inapplicable input; also a replay with no targets or only failed targets without results |
| 5 | Output creation, write or flush failed, including an existing destination |
| 130 | Replayed a report explicitly marked as interrupted |

The threshold order is `OK < INFO < LOW < MEDIUM < HIGH < CRITICAL`. Comparison is inclusive, case-insensitive and off by default. An output failure takes priority over findings. On replay an interruption takes priority over incompleteness, which takes priority over the threshold.

Limits: 256 certificate inputs per run, one stdin reference, 2 MiB per certificate file, 32 certificates per PEM and 32 KiB per decoded certificate. The combined input limit is 16 MiB, also the maximum size of a native document on replay. Outputs are not capped at the input size. Split large batches before saving them for replay.

## How it works

```mermaid
flowchart LR
  A["PEM or DER"] --> B["Parse X.509"]
  B --> C["Extract fields and assess dates or SAN"]
  C --> D["Native report"]
  E["Saved JSON 1.0"] --> D
  D --> F["Flat or grouped JSON"]
  D --> G["Native JSON or NDJSON"]
```

The diagram is the certificate report. The analyzer is a separate path: `parity` resolves the host, runs the sections, and writes testssl.sh files. The certificate CLI validates inputs before writing, holds the bounded batch in memory and serializes to a buffered writer. NDJSON describes the framing, not a promise that an incomplete batch is recoverable.

The source tree also includes the [parser notes](../crates/x509-check/README.md), [compatibility fixtures](../tests/compat/README.md), [development guide](../CONTRIBUTING.md) and the broader [architecture](ARCHITECTURE.md), [plan](PLAN.md) and [decision log](DECISIONS.md) in Russian. Design documents describe future work as well as what ships. The [JSON reference](output.md) describes the certificate report, not the analyzer fileout.

## Build targets

The [CI workflow](../.github/workflows/ci.yml) defines native jobs for Linux x86-64 GNU and musl, Linux arm64 GNU, macOS arm64 and Windows x86-64 MSVC. The [release workflow](../.github/workflows/release.yml) adds an Intel macOS binary cross-built on arm64, without a native smoke test. Unix artifacts use `.tar.gz` and Windows artifacts use `.zip`. This is the build matrix, not a claim that every target was tested on the machine used for the benchmark.
