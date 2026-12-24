# JSON and NDJSON reference

This page is the certificate report (`--active`, `--cert`, `--from-json`). A host without those flags writes the analyzer's testssl.sh fileout instead. See the [README](../README.md#output).

The default certificate report is a testssl.sh-style JSON array. Choose **native JSON** for storage, **flat or grouped JSON** for compatibility, and **NDJSON** for line-oriented processing. All five examples on this page come from one recorded offline run of certscan 0.2.0.

| `--format` | Top level | File shortcut | Example |
|---|---|---|---|
| `testssl-flat` | Array of findings | `--jsonfile FILE`, `-oj FILE` | [View JSON](samples/testssl-flat.json) |
| `testssl-pretty` | Object with `scanResult[]` | `--jsonfile-pretty FILE`, `-oJ FILE` | [View JSON](samples/testssl-pretty.json) |
| `json` | Object with `schema_version`, `targets[]` and `summary` | `--format json -o FILE` | [View JSON](samples/certscan-1.0.json) |
| `ndjson-host` | One object per target | `--format ndjson-host -o FILE` | [View lines](samples/hosts.ndjson) |
| `ndjson-finding` | One object per event | `--format ndjson-finding -o FILE` | [View lines](samples/findings.ndjson) |

`--json` means flat testssl.sh JSON, **not** `--format json`. `--json-pretty` selects the grouped layout. Use only one format selector. `--pretty` indents a JSON document; `--compact` removes indentation. Grouped output is indented by default. NDJSON stays compact, even with `--pretty`. `--format ndjson` aliases `ndjson-finding`.

## Flat JSON

Each file starts with a `service` row. Findings follow in catalog order. One final `scanTime` row belongs to the last target. Every object has five required string fields. The `ip` label is `host[/real-ip]` for live targets and `label[/label-ip]` for files. Here is a complete, shortened-by-selection run:

```sh
certscan --cert tests/certs/expired.pem --at 2026-12-22T00:00:00Z \
  --only cert_expirationStatus --pretty
```

```json
[
  {"id":"service","ip":"expired.pem/","port":"0","severity":"INFO","finding":"file"},
  {"id":"cert_expirationStatus","ip":"expired.pem/","port":"0","severity":"CRITICAL","finding":"expired"},
  {"id":"scanTime","ip":"expired.pem/","port":"0","severity":"INFO","finding":"1"}
]
```

- **`id`** is the compatibility identifier when available, otherwise the native ID.
- **`ip`** is `HOST/IP`, including the slash when no IP is supplied. IPv6 is not bracketed. **`port`** is a decimal string.
- **`severity`** is an assessment or `WARN` for an unassessed finding. A successful operation can still have a `CRITICAL` assessment.
- **`finding`** is always a string, including serials, dates, elapsed seconds and numbers. Parse JSON instead of splitting text on commas or newlines.
- **`cve`, `cwe` and `hint`** are optional strings carried over from imported data. Arrays of identifiers become space-separated strings. Empty optional values are omitted.

The native duration is in milliseconds. The compatibility footer rounds up to whole seconds, with a minimum of 1. In the [upstream writer](https://github.com/testssl/testssl.sh/blob/4f17be931a9d60f3f987975aea8221f1a8eaf7aa/testssl.sh#L1242-L1259) zero is reserved for interruption. An interrupted saved report emits `WARN` and `"Scan interrupted"`. An empty target list yields `[]` because there is no target to label.

## Grouped JSON

The [grouped sample](samples/testssl-pretty.json) uses the ordinary section layout of [testssl.sh 3.2.5](https://github.com/testssl/testssl.sh/releases/tag/v3.2.5). The envelope contains `Invocation`, `at`, `version`, `openssl`, `startTime`, `scanResult` and `scanTime`. The first five are strings. `startTime` is Unix seconds as text; `scanTime` is a positive integer or the string `"Scan interrupted"`.

Each `scanResult[]` entry carries the labels `targetHost`, `ip`, `port`, `rDNS` and `service`, all strings. Unlike flat rows, host and IP are separate. The section arrays are:

```text
pretest          protocols         grease             ciphers
serverPreferences  fs              serverDefaults     headerResponse
vulnerabilities  cipherTests       browserSimulations rating
```

Certificate results are in `serverDefaults`. Rows contain `id`, `severity`, `finding` and any nonempty optional strings, without duplicating the target address or port. Sections without data are empty arrays, not claims that a check passed. Imported groups with no known section use `pretest`.

The banner identifies certscan and does not invent an OpenSSL installation or a testssl.sh version. Compatibility covers the document shape and the tested certificate values, not all upstream options, probes, or wording. See the [pinned fixtures and comparison rules](../tests/compat/README.md).

## Native JSON 1.0

The [JSON Schema](schema/certscan-1.0.schema.json) describes **serialized native output**, not the two compatibility layouts or event streams. A single native document can be replayed using `--from-json`.

| Path | Meaning |
|---|---|
| `schema_version` | String `"1.0"`, separate from the application version |
| `scanner` | Producer name, version and optional build commit |
| `scan` | UUID, real start and finish, elapsed milliseconds, optional `evaluated_at` and run metadata |
| `targets[].target` | File basename, `stdin` or the live target string; labels, optional IP family, numeric port and service (`file` or `https`) |
| `targets[].status` | `completed`, `partial`, `unreachable`, `not_tls`, `blocked_or_down` or `error` |
| `targets[].results[]` | Native and compatibility IDs, group, title, execution status, severity, finding, structured `raw` data and optional error |
| `targets[].errors` | Target-level errors, distinct from observations |
| `summary` | Target totals, known connection count, counts per severity and an interruption flag |

`status` records whether a result was obtained: `ok`, `not_applicable`, `not_tested`, `skipped_budget` or `error`. An unassessed `severity` is present as JSON `null`. Non-`ok` results do not count towards thresholds or severity totals. A successfully evaluated, expired leaf has `status: "ok"` and `severity: "CRITICAL"`.

Exit codes: **0** all targets completed with nothing at or above `--fail-on`; **1** a finding at or above `--fail-on`; **2** bad arguments; **3** at least one target failed or errored — a live target that does not resolve or connect (`unreachable`) or fails the TLS handshake (`not_tls`); **4** no targets in the document; **5** output error; **130** interrupted. Counts refer to **rows**, not distinct certificates. An expired leaf can contribute two critical rows, one for its validity and one for its end date. `service` and `scanTime` are synthetic compatibility records and do not affect totals. File inputs have zero connections; live inputs count one per target that completed the TLS handshake. For historical imports without connection counts, the missing values stay unknown and no aggregate count is invented.

## Certificate fields

Run `certscan --list-checks` for the exact mapping accepted by `--only`. The same underlying data is used for every output layout.

| Native ID | Compatibility ID | Value |
|---|---|---|
| `cert.count` | `cert_numbers` | One designated leaf per input |
| `cert.signature` | `cert_signatureAlgorithm` | Signature algorithm name or OID, not a signature validation result |
| `cert.key` | `cert_keySize` | Public key type and bit count when known |
| `cert.key_usage` | `cert_keyUsage` | Key usage text |
| `cert.extended_key_usage` | `cert_extKeyUsage` | Extended key usages |
| `cert.serial` | `cert_serialNumber` | Uppercase hexadecimal, without the DER sign pad |
| `cert.serial_length` | `cert_serialNumberLen` | Serial size in bytes; values over 20 bytes marked `LOW` |
| `cert.sha1` | `cert_fingerprintSHA1` | SHA-1 of DER, for legacy identification only |
| `cert.sha256` | `cert_fingerprintSHA256` | SHA-256 of DER |
| `cert.pem` | `cert` | Public PEM with one Base64 line |
| `cert.common_name` | `cert_commonName` | First subject CN or a missing-field note |
| `cert.san` | `cert_subjectAltName` | SAN entries in certificate order |
| `cert.name` | `cert_trust` | Leaf SAN match only; requires `--check-name` |
| `cert.validity` | `cert_expirationStatus` | Current, expiring, expired or not yet valid |
| `cert.not_before` | `cert_notBefore` | UTC start, formatted as `YYYY-MM-DD HH:MM` |
| `cert.not_after` | `cert_notAfter` | UTC end, with the validity assessment |
| `cert.chain.pem` | `intermediate_cert` | Public PEM of an additional block |
| `cert.chain.sha256` | `intermediate_cert_fingerprintSHA256` | SHA-256 of that block's DER |
| `cert.chain.not_before` | `intermediate_cert_notBefore` | UTC start |
| `cert.chain.not_after` | `intermediate_cert_notAfter` | UTC end |
| `cert.chain.validity` | `intermediate_cert_expiration` | Additional block's validity window |
| `cert.chain.names` | `intermediate_cert_chain` | Subject and issuer names, not a verified relationship |

Additional blocks use a suffix such as `intermediate_cert_notAfter <#1>` and a native `raw.index`. Filter on the unnumbered base ID. A current additional certificate with at most 20 days remaining is `HIGH`; at most 40 days is `MEDIUM`; otherwise it is `OK`. A future certificate is `HIGH` and an expired one is `CRITICAL`. See [leaf rules](README.md#is-the-certificate-current-at-deployment-time) for the distinct leaf thresholds.

## NDJSON

`ndjson-host` writes the native target record plus `type: "host"` and `scan_id`. It has no run header or summary. `ndjson-finding` keeps the following order:

1. One `scan_start` record with the scan ID, schema version and timestamps.
2. A `host` record for each input, immediately followed by its `finding` records. A finding's `target` is the short input label. Keep the host boundary when file basenames repeat.
3. One `scan_end` record containing `finished_at` and `summary`.

Each physical line is independently parseable JSON. Newlines inside a value are escaped. Readers of event streams can require `scan_end` to detect truncated output.

## Reproduce the samples

The bundled examples use two synthetic files and five selected fields. Run in a fresh output directory or choose new paths. A new collection gets a different UUID, start time and measured duration; replaying the bundled report preserves those values.

```sh
certscan --cert tests/certs/leaf.pem --cert tests/certs/expired.pem \
  --at 2026-12-22T00:00:00Z --no-pem \
  --only cert.serial,cert.sha256,cert.common_name,cert.validity,cert.not_after \
  --format json --pretty -o run.json

certscan --from-json run.json --pretty -oj flat.json
certscan --from-json run.json -oJ grouped.json
certscan --from-json run.json --format ndjson-host -o hosts.ndjson
certscan --from-json run.json --format ndjson-finding -o findings.ndjson
```

The workspace tests re-render all five [samples](samples/) and compare their contents. The full-scan file below is a separate recorded run and is not part of that comparison. The [historical SSLyze examples](legacy-output.md) in the source tree were created before this CLI and are **not** certscan measurements. Their native document is retained as a backwards-compatibility fixture.

## Full live scan

The five samples above are an offline certificate reading. `--preset full` is a live scan: it also probes each cipher, capped at 48, and eight client profiles.

[full-scan-local.json](samples/full-scan-local.json) is one run of certscan 0.2.0 on 2026-12-23 against a local TLS listener at `127.0.0.1:49425`. It is not a measurement of a public host. The scan id, timestamps and the ephemeral port belong to that run. DNS checks are `not_applicable` because the target is an IP literal. QUIC says `not offered`: the probe is version negotiation, and that listener had no UDP service. `rating.local.grade` is certscan's own table, not an SSL Labs grade.

The listener was a local OpenSSL 4.1.1 server with a two-day test certificate (`CN=local.test`, SAN `IP:127.0.0.1` and `DNS:local.test`). The command was:

```sh
certscan 127.0.0.1:49425 --preset full --format json --pretty --no-pem --timeout 8
```

Repeating it needs such a listener. The bundled file is that recorded run: 82 findings, 88 connections, 2197 ms. The scan object is:

```json
{
  "id": "20cc2be0-20a4-4df4-9641-114f9d3c2fbb",
  "started_at": "2026-12-23T19:16:14Z",
  "finished_at": "2026-12-23T19:16:16Z",
  "duration_ms": 2197,
  "evaluated_at": "2026-12-23T19:16:14Z",
  "args": [],
  "preset": "full",
  "profile": null,
  "config_hash": null
}
```

The file is the scanner's own output, not a cleaned example. In this run `cipher.survey.cbc` says CBC was not offered, while `vuln.derived.LUCKY13` says a CBC suite was offered, and the negotiated order lists `ECDHE-ECDSA-AES256-SHA384` and `ECDHE-ECDSA-AES128-SHA256`.
