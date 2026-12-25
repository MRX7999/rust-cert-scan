# Analyzer compared with testssl.sh

On 25 December 2026, certscan and the real testssl.sh 3.2.5 scanned the same three local TLS servers. No finding present in both reports had a different severity, and both tools gave the same grade on every server. A median certscan run took 0.11 to 0.19 s. A median testssl.sh run took 78 to 223 s.

This is a loopback test on one busy laptop, with three server configurations. It does not predict the speed ratio over a real network, and it is not a claim of full parity.

<p align="center"><img src="visuals/analyzer-speed.svg" alt="Median full scan: certscan 0.11, 0.13 and 0.19 s; testssl.sh 93, 78 and 223 s. Logarithmic scale." width="100%"></p>

## Time

| Server | certscan, median (min to max) | testssl.sh, median (min to max) | Ratio of medians | Connections: certscan / testssl.sh |
|---|---:|---:|---:|---:|
| `modern` | 0.112 s (0.094 to 0.118) | 93.4 s (91.7 to 122.5) | 834× | 133 / 160 |
| `tls13-only` | 0.131 s (0.127 to 0.135) | 78.3 s (74.9 to 81.2) | 597× | 101 / 126 |
| `legacy` | 0.193 s (0.180 to 0.381) | 223.2 s (180.3 to 241.4) | 1156× | 209 / 293 |

Three runs per tool and server. The first tool alternates between runs. The server counts accepted connections, so the short time does not come from skipping the scan. Four probes that testssl.sh sends are missing from certscan, which probably explains part of the connection gap.

Read the ratio with these limits:

- **The machine was busy.** A compiler job and an antivirus scanner were running. The one-minute load average, sampled after each run, ranged from 4 to 84 on 12 cores. testssl.sh starts many short processes, so this load probably slows it more than certscan.
- **Loopback has almost no delay.** On a real network both tools wait for the server, so expect a smaller ratio. A silent server can hold certscan for many seconds.
- **One platform.** macOS ships Bash 3.2. A Linux machine with a newer Bash was not measured.

## Findings

<p align="center"><img src="visuals/analyzer-match.svg" alt="Identical findings: 147 on modern, 142 on tls13-only, 196 on legacy. No severity differences." width="100%"></p>

| Server | Identical | Text differs | Severity differs | Only testssl.sh | Only certscan | Grade, both tools |
|---|---:|---:|---:|---:|---:|---|
| `modern` | 147 | 4 | 0 | 5 | 1 | A+ |
| `tls13-only` | 142 | 2 | 0 | 5 | 1 | A+ |
| `legacy` | 196 | 20 | 0 | 5 | 1 | T, self-signed |

"Identical" means the same `id`, `severity` and `finding` text in flat JSON. `scanTime` is excluded. The table shows the third run. Counts were the same in every run except the first `modern` run, where one more text differed (146 identical, 5 different). The runner stores details for the last run only, so that extra line is not identified.

### Only in testssl.sh

| Finding | Why |
|---|---|
| `heartbleed`, `CCS`, `ticketbleed`, `ROBOT` | certscan does not send these probes in any mode. testssl.sh reported `OK` for all four on every server here. On a vulnerable server, certscan would miss the problem |
| `engine_problem` | A warning about the local OpenSSL binary, which certscan does not use |

certscan adds one finding, `rating_note`. It says that the four probes are not part of the grade.

### Different text

| Finding | Server | testssl.sh | certscan | Explanation |
|---|---|---|---|---|
| `cert` | all | PEM with line breaks | PEM with a literal `\n` | **certscan defect.** The JSON escapes the backslash twice. Replace `\n` with a line break before parsing the PEM |
| `HTTP_headerTime` | all | server clock | server clock | The scans ran at different moments |
| `TLS_extensions` | `modern`, `legacy` | no `supported_groups` | includes `supported_groups/#10` | certscan lists one more extension |
| `sessionresumption_ID` | `modern`, `legacy` | `supported` | `not supported` | The answer depends on the TLS version. A separate `openssl s_client -no_ticket` check of the `legacy` configuration resumed over TLS 1.3 and did not resume over TLS 1.2 |
| `cipher-tls1*_x…`, 15 ECDHE rows | `legacy` | `ECDH 253` (X25519) | `ECDH 521` (P-521) | The server follows the client's preference, and certscan lists P-521 before X25519. Suites and severities match |
| `LOGJAM-common_primes` | `legacy` | RFC 3526 group 14 | RFC 7919 ffdhe2048 | The server sends either prime, depending on the ClientHello. A capture showed both. With `-J` alone, certscan also reports group 14 |

## Servers

All three are Node.js HTTPS servers on `127.0.0.1`, started by the runner. Keys are generated in a temporary directory and deleted afterwards.

| Name | Configuration |
|---|---|
| `modern` | TLS 1.2 and 1.3, ECDSA P-256, AEAD suites, HSTS, certificate from a local CA passed with `--add-ca` |
| `tls13-only` | TLS 1.3, RSA 2048, HSTS, same local CA |
| `legacy` | TLS 1.0 to 1.3, RSA 2048, CBC and static RSA suites, self-signed, no HSTS |

These servers do not cover SSLv2, SSLv3, RC4, 3DES, export suites, client certificates, STARTTLS, or a server with a known vulnerability. Those paths were not compared.

## Environment

| Component | Value |
|---|---|
| Machine | Apple M3 Pro, 12 cores, arm64, Darwin 27.3.0 |
| certscan | CI build of commit [`605773f`](https://github.com/MRX7999/rust-cert-scan/commit/605773f6bb5ab8c0e51006867c9ddf885931c531) from [run 51675482891](https://github.com/MRX7999/rust-cert-scan/actions/runs/51675482891). It prints `0.3.0`, but it is newer than the v0.3.0 release |
| certscan SHA-256 | `bb83eaec7010b7bec7887f1d13dd0318a7a514e9c73b3598806f1e7f5ce65951` |
| testssl.sh | [3.2.5](https://github.com/testssl/testssl.sh/releases/tag/v3.2.5), SHA-256 `cf49497b6c43bd3b906a017a91ea87a8ca73d0f8682bf947f802f4df04acecb3` |
| testssl.sh runtime | Bash 3.2.57, OpenSSL 3.6.3 from Homebrew |
| Servers | Node.js 26.12.1, OpenSSL 4.1.1 |

Both tools received `--warnings batch --color 0 --nodns none --ip 127.0.0.1 --jsonfile FILE`, plus `--add-ca` where the table says so. testssl.sh also received `--openssl`. Neither ran with `-9`, so GREASE is not in this comparison.

## Reproduce

You need Node.js 20 or newer, `/bin/bash`, OpenSSL 3, and a complete testssl.sh 3.2.5 checkout with its `etc/` directory. The runner checks the script's SHA-256. The recorded run took about 20 minutes.

```sh
git clone --depth 1 --branch v3.2.5 https://github.com/testssl/testssl.sh.git /tmp/testssl
cargo build --release --locked -p cli
node benches/analyzer/compare.mjs --source /tmp/testssl/testssl.sh --runs 3 --out result.json
```

`--stand modern` limits the run to one server. `--binary` selects another certscan build. An incomplete scan stops the comparison.

[Raw results with every finding and timing](../benches/analyzer/results/2026-12-25-darwin-arm64.json) · [Runner](../benches/analyzer/compare.mjs) · [Local PEM benchmark](BENCHMARKS.md)
