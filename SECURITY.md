# Security and data handling

## Network behavior

The 0.4.0 CLI has three ways to run:

- **Files:** `--cert` and `--from-json` never open a connection, resolve a name, follow URLs from certificate extensions, or call an external OpenSSL executable. A name or IP is a comparison value or label, never a destination.
- **Analyzer:** a host without `--active` is an explicit instruction to connect, and it is the default. One scan opens many connections: 101 to 209 in the [recorded runs](docs/ANALYZER-COMPARISON.md). It offers old protocols and weak ciphers, sends malformed or unusual ClientHello messages, requests the page over HTTP and queries DNS. It contacts OCSP, CRL and pwnedkeys.com servers only with `--phone-out`. It does not send the Heartbleed, CCS, Ticketbleed or ROBOT probes. Expect an intrusion detection system to notice it.
- **Certificate report:** with `--active`, a positional target (domain, IP, `host:port`, `https://` URL) is an explicit instruction to connect. The program resolves the name through the system resolver, opens TCP connections, completes a TLS handshake and records the certificate chain the endpoint presented. A default live scan also sends one `GET /` on that session, queries DNS for CAA, MX and TLSA when the target is a name, and sends a UDP QUIC version-negotiation probe. It does not retrieve OCSP or CRL over the network and does not follow URLs from certificate extensions. `--preset full` adds one ClientHello per cipher, capped at 48, and eight client-profile handshakes. `--starttls` speaks the named protocol before TLS.

The live mode deliberately accepts any presented certificate — expired, self-signed or mismatched — so the chain is recorded as an **observation**, not a verdict. Because the handshake accepts the peer without validation, an active interceptor (MITM) positioned between certscan and the target can substitute its own chain, and the report cannot distinguish that from the endpoint's real chain. The parser does not validate signatures, issuer relationships, trusted roots or revocation. A matching SAN or a current date alone must not be used as a trust decision.

## Keep reports private

- Supply certificate files only. The parser rejects mixed certificate and key PEMs. Do not send a private key, even to reproduce a parsing problem.
- A live report names your scanning targets and their resolved addresses. Live scans are visible to the scanned network and its logging, exactly like any other TLS client connection from the same machine.
- Public certificates can disclose internal DNS names, IP addresses, organizations and serial numbers. The default output includes public PEM bodies. Use `--no-pem` at collection time or `--only` with a narrow field list.
- A native report stores file basenames rather than local paths. Diagnostics on stderr can contain the path. Saved reports may already contain other metadata, paths or raw data. `--from-json` is a converter, not a sanitizer.
- Write to an access-controlled directory. File outputs are created without replacing an existing destination. Treat imported findings as untrusted text and escape them for the destination, especially HTML or shell contexts.

The [input limits and exit codes](docs/README.md) are part of the CLI contract. A missing result is not an affirmative check. If a report was interrupted or a required input failed, inspect the process exit status before using the data.

## Report a defect

Prefer a [private GitHub security advisory](https://github.com/MRX7999/rust-cert-scan/security/advisories/new) if available. If it is unavailable, open a [minimal issue](https://github.com/MRX7999/rust-cert-scan/issues/new/choose) asking for a private channel. Do not disclose sensitive inputs or operational details in public.

Include the version or commit, platform, exact flags with paths and labels removed, expected behavior, actual exit code and a minimal synthetic example. The fixtures under `tests/certs/` contain public test certificates only. Do not attach real keys, credentials, live customer certificates or full production reports.

Maintenance is best-effort on the current code line. The early [v0.1.0 build](https://github.com/MRX7999/rust-cert-scan/releases/tag/v0.1.0) does not implement certificate reports. Crates are internal to the workspace and do not promise a stable Rust API.
