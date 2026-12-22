# x509-check

This library reads a local certificate, not a TLS conversation. It returns owned facts about each block in the order supplied. The CLI assigns meaning to the first block, selects which rows to report and applies time thresholds. The library never opens a socket or retrieves issuer or revocation data.

## Parser choice

- **[x509-parser](https://docs.rs/x509-parser/0.18.1/x509_parser/)** decodes certificate structures and extensions. The wrapper checks for unconsumed DER bytes, repeated extensions, extension parse errors, unusable SAN IP lengths and inverted validity windows. Unknown algorithm OIDs can still be displayed.
- **[rustls-webpki](https://docs.rs/rustls-webpki/0.103.17/webpki/)** performs the optional DNS or IP name match against the leaf SAN. A match is independent of the certificate's validity dates, signature and trust chain. The certificate's Common Name is not a fallback.
- **RustCrypto SHA-1 and SHA-256** hash the original DER bytes. The output uses uppercase hexadecimal without separators. SHA-1 is present for matching legacy identifiers; it is not used for trust decisions.
- **data-encoding** handles Base64 and hex. The loader accepts only whole certificate blocks, so it never silently skips a key in a mixed PEM file. PEM rendering normalizes wrapping to one body line.

This split keeps certificate parsing, identity matching, report policy and JSON formatting separate. The release CLI does not need an installed OpenSSL binary. The [external comparison](../../tests/compat/README.md) uses OpenSSL solely for the reference implementation.

## Inputs and invariants

`parse` accepts one DER certificate or up to 32 PEM blocks with `CERTIFICATE` boundaries. Input is limited to 2 MiB, each decoded certificate to 32 KiB. It accepts LF or CRLF and blank lines. A trailing partial object invalidates the whole input. Additional blocks do not imply a verified issuer relationship.

The fixtures are generated for tests and contain **no private keys**. They are independent examples, not a CA hierarchy.

| File | Key | Purpose |
|---|---|---|
| [leaf.pem](../../tests/certs/leaf.pem) | EC P-256 | Sign-padded serial, wildcard, IPv4 and IPv6 SANs, key usage and EKU |
| [expired.pem](../../tests/certs/expired.pem) | Ed25519 | Expired certificate with no subject CN |
| [rsa.pem](../../tests/certs/rsa.pem) | RSA 2048 | Modulus size and extra-block reporting |

```sh
cargo test --locked -p x509-check
cargo test --locked -p cli --test reports
```

The parser tests exercise DER truncation, malformed PEM, size and count bounds, round trips, DNS wildcards and both IP families. They do not claim signature, path, SCT or revocation validation.
