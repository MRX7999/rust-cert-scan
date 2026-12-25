# Offline certificate benchmark

On 22 December 2026, certscan 0.2.0 took **3.76 ms** at the median to read one PEM file, extract the serial number and two fingerprints, and write flat JSON. The corresponding functions from [testssl.sh 3.2.5](https://github.com/testssl/testssl.sh/releases/tag/v3.2.5) took **77.80 ms** in the same harness. Both outputs were parsed and compared after every invocation pair.

This measures a local reporting task, not an end-to-end run of testssl.sh. For full scans by both tools, see the [analyzer comparison](ANALYZER-COMPARISON.md). There was no endpoint, DNS lookup, TLS session, chain validation or network timing. Do not extrapolate the ratios to a live service. The binary measured here is the file-only offline build; the released 0.2.0 binary additionally contains the live-target mode, which adds dependencies (rustls, ring, tokio) but does not change the file path being timed.

## Results

All times are elapsed milliseconds per process, including input and output. Each case has 3 warm-up pairs followed by 21 measured pairs. The whole run consists of 84 measured pairs and 12 warm-up pairs.

| Inputs | Layout | Rust p50 | Rust p95 | Bash + OpenSSL p50 | Bash + OpenSSL p95 | p50 ratio |
|---:|---|---:|---:|---:|---:|---:|
| 1 | Flat | 3.76 | 4.74 | 77.80 | 81.70 | 20.7× |
| 1 | Grouped | 4.04 | 4.93 | 115.74 | 153.14 | 28.7× |
| 3 | Flat | 3.88 | 4.30 | 203.13 | 245.19 | 52.4× |
| 3 | Grouped | 4.13 | 4.96 | 316.72 | 455.03 | 76.6× |

[Raw samples, input hashes and build identity](../benches/certificate/results/2026-12-22-darwin-arm64.json) · [Runner](../benches/certificate/compare.mjs) · [Reference driver](../tests/compat/driver.bash)

The ratio divides the reference median by the Rust median before rounding. For example, `77.803500 / 3.758375 = 20.7014` for one flat document. Percentiles use the nearest rank: the 11th and 20th sorted observations of 21. A ratio is not an estimate of saved network time.

## What was timed

Both processes start fresh for each trial, read the same local input files and write to a new JSON path. The selected IDs are `cert_serialNumber`, `cert_fingerprintSHA1` and `cert_fingerprintSHA256`. The one-file case uses [leaf.pem](../tests/certs/leaf.pem). The three-file case adds [expired.pem](../tests/certs/expired.pem) and [rsa.pem](../tests/certs/rsa.pem) as independent targets, not as a chain.

The Rust side is the actual release CLI, including argument parsing, loading, X.509 parsing, hashing, field selection and publication of the file. The reference is a Bash driver with ten original helper functions extracted from [commit 4f17be93](https://github.com/testssl/testssl.sh/commit/4f17be931a9d60f3f987975aea8221f1a8eaf7aa). It calls the [upstream extraction function](https://github.com/testssl/testssl.sh/blob/4f17be931a9d60f3f987975aea8221f1a8eaf7aa/testssl.sh#L9084-L9103) three times per file and uses the [upstream JSON writer](https://github.com/testssl/testssl.sh/blob/4f17be931a9d60f3f987975aea8221f1a8eaf7aa/testssl.sh#L1242-L1379). It does not start the upstream application.

- **Clock:** Node's monotonic `process.hrtime.bigint()` around synchronous child process execution. Timing ends after the child exits. No disk durability barrier is requested.
- **Order:** the first implementation alternates on each pair. No concurrent launches. The caches are warm after the initial runs.
- **Excluded:** compiling, obtaining and verifying the upstream source, preparing the driver, reading back the results and checking JSON equality.
- **Checked outside the timer:** successful exit, empty stdout, valid JSON, matching array sizes, field values, labels, sections and types. Only the banner, actual start timestamp and elapsed time are normalized. One-file results also match the [saved reference fixtures](../tests/compat/golden/).
- **Not a single-variable experiment:** the Rust implementation parses in-process. The Bash path launches three OpenSSL processes per file and uses shell operations to write JSON. Process startup, filesystem behavior and the local shell all affect the observed difference.

The `scanTime` field is not the clock for this benchmark. The driver fixes it to 1 to avoid the original interruption sentinel. The Rust representation also has a minimum of one second. The [raw samples](../benches/certificate/results/2026-12-22-darwin-arm64.json) retain the actual wall times.

## Environment

| Component | Recorded value |
|---|---|
| Machine | Apple M3 Pro, arm64, macOS 27.3, Darwin 27.3.0 |
| certscan | 0.2.0, `aarch64-apple-darwin`, release profile, fat LTO, one codegen unit |
| Rust | rustc 1.96.1 |
| Reference | Bash 3.2.57, OpenSSL 3.6.3 |
| Runner | Node.js 26.12.1, no npm dependencies |
| Source SHA-256 | `cf49497b6c43bd3b906a017a91ea87a8ca73d0f8682bf947f802f4df04acecb3` |

These are measurements from one machine and three small synthetic certificates. A different OS, CPU, OpenSSL build or filesystem can change both absolute time and relative speed.

## Reproduce

Run from the source root on a POSIX machine with Rust, Node.js 20 or newer, `/bin/bash` and OpenSSL 3. The reference must be the exact upstream file with LF line endings. The harness checks its SHA-256 before it uses the selected functions. The full script is never sourced or launched.

```sh
cargo build --release --locked -p cli
export OPENSSL="$(command -v openssl)"
"$OPENSSL" version

# Use a local copy of the pinned 3.2.5 source. No network is needed for the run.
node benches/certificate/compare.mjs --source /path/to/testssl.sh --check
node benches/certificate/compare.mjs --source /path/to/testssl.sh --runs 21
```

To match the recorded macOS build, use `cargo build --release --locked -p cli --target aarch64-apple-darwin` and add `--binary target/aarch64-apple-darwin/release/certscan` to the runner. For Homebrew OpenSSL, set `OPENSSL="$(brew --prefix openssl@3)/bin/openssl"`. If you already have a binary archive, use `--binary ./certscan`.

Alternatively, pass the pinned bytes from the GitHub CLI. Downloading happens before the stopwatch starts:

```sh
set -o pipefail
gh api 'repos/testssl/testssl.sh/contents/testssl.sh?ref=4f17be931a9d60f3f987975aea8221f1a8eaf7aa' \
  -H 'Accept: application/vnd.github.raw+json' | \
  node benches/certificate/compare.mjs --runs 21
```

`--check` runs one pair per case without collecting a timing report. A timing run prints JSON only after all cases match. A changed reference, missing field, invalid JSON or unsuccessful command stops the comparison.
