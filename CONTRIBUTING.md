# Contributing

Public guides, CLI help and test instructions are in English. The design records (`docs/ARCHITECTURE.md`, `docs/PLAN.md`, `docs/DECISIONS.md`), Rust comments and rustdoc stay Russian, matching the code already in the tree.

## Before you change code

Read the task you are implementing in [docs/PLAN.md](docs/PLAN.md) and the decisions that constrain it in [docs/DECISIONS.md](docs/DECISIONS.md). On conflict, the decision log wins.

New dependencies go in through `cargo add` so the version is real and lands in `Cargo.lock`. Then `cargo deny check`. Git dependencies and registries other than crates.io are denied.

Do not add a check, fixture or test that contacts anything except `127.0.0.1` or the docker-compose network in `tests/`. Do not commit keys, live certificates, or captures from a host you do not own.

## Bar

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo xtask schema --check
cargo deny check
cargo audit
```

`unsafe_code` is forbidden for the whole workspace (D-10). The `fuzz/` workspace is excluded and is the only place a fuzzer harness may break that rule.

Parsers do not use `unwrap`, `expect`, `panic!` or unchecked indexing. Public items have rustdoc. Those comments are Russian.

Integration tests that need Docker or an OpenSSL server are `#[ignore]`. Ordinary CLI and JSON tests use [synthetic certificates](tests/certs/) and [stored reference output](tests/compat/README.md) only. The independent reference comparison is an explicit developer command, not part of the default test suite.

For a report change, update the [output guide](docs/output.md), compare the five samples and rerun `cargo xtask schema` if the serialized native types changed. Never regenerate the original writer fixtures with the Rust implementation. For an end-to-end package check, run the commands below on a native build host with Bash, jq and Node.js 20+ available. Packaging includes the third-party notices for the selected target using Cargo metadata, without npm dependencies.

```sh
export TARGET="$(rustc -vV | sed -n 's/^host: //p')"
cargo build --release --locked -p cli --target "$TARGET"
bash .github/scripts/smoke.sh
REF_NAME=dev bash .github/scripts/package.sh
```

## Development commands

```sh
cargo xtask --help
cargo xtask ci
cargo xtask update-data
cargo xtask record-fixture --help
cargo xtask fuzz-seeds
cargo xtask schema
cargo xtask schema --check
```

`xtask` help is in Russian. The schema command derives the serialized native document from `output::Report`. Check mode reads the committed file without changing it. A workspace test also checks for drift.

## Pull requests

Say which plan task the change closes, or say that it is outside the plan and why. Keep the diff to that task. Do not reformat unrelated files.

CI runs on Linux x86_64 (glibc and musl), Linux arm64, macOS arm64 and Windows x86_64. It builds a release binary, smoke-tests it, and uploads an archive. A docs-only change does not start that matrix.
