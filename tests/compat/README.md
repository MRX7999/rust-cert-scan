# Certificate report compatibility

This directory fixes the reference for the offline certificate subset. It compares **parsed JSON**, not whitespace or the number of probes in a network scan. Both stored fixtures were emitted by functions from [testssl.sh v3.2.5](https://github.com/testssl/testssl.sh/releases/tag/v3.2.5), not by the Rust writer.

| Artifact | Purpose |
|---|---|
| [golden/flat.json](golden/flat.json) | `service`, serial number, two fingerprints and the final `scanTime` |
| [golden/pretty.json](golden/pretty.json) | Run metadata, target labels and all twelve ordinary section arrays |
| [reader.jq](reader.jq) | The same JSON consumer for both layouts and both implementations |
| [driver.bash](driver.bash) | Local data and call sequence supplied to upstream functions |
| [compare.mjs](../../benches/certificate/compare.mjs) | Verifies the upstream source hash, isolates functions, launches both processes and checks equality |

## Pinned reference

- **Revision:** [4f17be931a9d60f3f987975aea8221f1a8eaf7aa](https://github.com/testssl/testssl.sh/commit/4f17be931a9d60f3f987975aea8221f1a8eaf7aa), GPLv2, copyright the testssl.sh authors.
- **Source:** [testssl.sh](https://github.com/testssl/testssl.sh/blob/4f17be931a9d60f3f987975aea8221f1a8eaf7aa/testssl.sh), SHA-256 `cf49497b6c43bd3b906a017a91ea87a8ca73d0f8682bf947f802f4df04acecb3`.
- **Extraction:** the runner selects ten function definitions by inclusive line ranges from the verified file. See the [JSON writer](https://github.com/testssl/testssl.sh/blob/4f17be931a9d60f3f987975aea8221f1a8eaf7aa/testssl.sh#L1242-L1379) and [certificate identifiers](https://github.com/testssl/testssl.sh/blob/4f17be931a9d60f3f987975aea8221f1a8eaf7aa/testssl.sh#L9084-L9103). No upstream entry point is run.
- **Inputs:** the public test certificates in [tests/certs](../certs/). A single leaf uses `api.example.test` and `192.0.2.27:443` as labels. Batch comparisons use the three basenames. The harness supplies `service=file` and fixed banner and timing data.

## What equality means

Keys, types, order of arrays, section names, serial and fingerprint values must match. Flat rows include the address and string port. Grouped findings omit them. The comparison tolerates variable positive elapsed times and, in grouped JSON, the five identifying or time-related header values. The Rust integration tests verify the Rust banner separately. The upstream banner in a fixture describes the driver, not the benchmark environment.

Only `cert_serialNumber`, `cert_fingerprintSHA1` and `cert_fingerprintSHA256` are compared end-to-end against the upstream extraction functions. The fixtures do not establish phrasing or severity parity for all other certificate fields. There is no assumption of equivalence for unimplemented checks, nonstandard section modes, certificate paths or live sessions.

## Run the checks

The normal Rust test suite uses checked-in data only. It does not need OpenSSL or a network:

```sh
cargo test --locked -p cli --test reports
cargo test --locked -p output --test json_contract
```

Use one reader on the reference and a new Rust report:

```sh
jq -cS -f tests/compat/reader.jq tests/compat/golden/pretty.json
certscan --cert tests/certs/leaf.pem --host api.example.test \
  --ip 192.0.2.27 --port 443 --no-pem | jq -cS -f tests/compat/reader.jq
```

To check the live reference functions against the release build, point the runner at a local copy of the pinned source. `--fixtures` emits the original parsed objects to stdout for review; it never replaces the checked-in files by itself.

```sh
cargo build --release --locked -p cli
node benches/certificate/compare.mjs --source /path/to/testssl.sh --check
node benches/certificate/compare.mjs --source /path/to/testssl.sh --fixtures
```

See [the benchmark guide](../../docs/BENCHMARKS.md) for prerequisites, an alternative input pipeline and raw data. When updating the reference, review the function ranges, hash and expected data together; do not refresh a failing fixture from certscan's output.
