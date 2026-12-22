# Security and data handling

## Offline boundary

The 0.2.0 CLI reads local certificates and saved certscan reports. It does not resolve names, open connections, follow URLs from certificate extensions, or call an external OpenSSL executable. A name or IP is a comparison value or label, never a destination.

The certificate parser checks encoding and extracts fields. It does not validate the signature, issuer relationship, trusted roots, revocation status or use of a key in production. A matching SAN or a current date alone must not be used as a trust decision.

## Keep reports private

- Supply certificate files only. The parser rejects mixed certificate and key PEMs. Do not send a private key, even to reproduce a parsing problem.
- Public certificates can disclose internal DNS names, IP addresses, organizations and serial numbers. The default output includes public PEM bodies. Use `--no-pem` at collection time or `--only` with a narrow field list.
- A native report stores file basenames rather than local paths. Diagnostics on stderr can contain the path. Saved reports may already contain other metadata, paths or raw data. `--from-json` is a converter, not a sanitizer.
- Write to an access-controlled directory. File outputs are created without replacing an existing destination. Treat imported findings as untrusted text and escape them for the destination, especially HTML or shell contexts.

The [input limits and exit codes](docs/README.md) are part of the CLI contract. A missing result is not an affirmative check. If a report was interrupted or a required input failed, inspect the process exit status before using the data.

## Report a defect

Prefer a [private GitHub security advisory](https://github.com/MRX7999/rust-cert-scan/security/advisories/new) if available. If it is unavailable, open a [minimal issue](https://github.com/MRX7999/rust-cert-scan/issues/new/choose) asking for a private channel. Do not disclose sensitive inputs or operational details in public.

Include the version or commit, platform, exact flags with paths and labels removed, expected behavior, actual exit code and a minimal synthetic example. The fixtures under `tests/certs/` contain public test certificates only. Do not attach real keys, credentials, live customer certificates or full production reports.

Maintenance is best-effort on the current code line. The early [v0.1.0 build](https://github.com/MRX7999/rust-cert-scan/releases/tag/v0.1.0) does not implement certificate reports. Crates are internal to the workspace and do not promise a stable Rust API.
