# crakit

A Rust CLI and library for generating deterministic SBOMs, checking EU Cyber Resilience Act (CRA) release readiness, and sealing firmware or binary releases with Ed25519 signatures.

It parses `Cargo.lock` (v3 and v4) directly without invoking `cargo metadata`, so CI gates and offline build hosts can produce byte-reproducible CycloneDX 1.5 and SPDX 2.3 JSON SBOMs in tens of milliseconds.

![crakit offline wall-clock benchmarks across five Rust workspaces from 27 to 476 locked crates](docs/bench.png)

*Regenerate the chart with `python bench/plot.py`.*

## Why this exists

Under the EU Cyber Resilience Act, vulnerability-reporting obligations begin in September 2026 and full compliance requirements—including machine-readable SBOMs, security update support windows, and signed release artifacts—apply in December 2027. `crakit` gives embedded and Rust teams a small, auditable, `unsafe`-free (`#![forbid(unsafe_code)]`) release gate that produces signed evidence bundles customers and auditors can verify offline.

## Quickstart

```bash
cargo build --release -j 2

# 1. Scaffold a starter crakit.toml policy in your repo
crakit init --project .

# 2. Generate an Ed25519 release signing keypair (keep release.key offline or in CI secrets)
crakit keygen --out ./keys

# 3. Generate deterministic SBOMs (CycloneDX 1.5 or SPDX 2.3)
crakit sbom --project . --format cyclonedx --out sbom.cyclonedx.json
crakit sbom --project . --format spdx --out sbom.spdx.json

# 4. Run the CI compliance gate (exits 2 on policy failure)
crakit check --project . --advisories osv.json --vex vex.json --report cra-report.md

# 5. Build a signed release bundle (artifact + CycloneDX + SPDX + report + manifest + .sig)
crakit bundle --project . --artifact firmware.bin --key ./keys/release.key \
  --out ./release-bundle --hw-rev 1 --support-until 2029-12-31

# 6. Verify offline with zero trust (checks Ed25519 signature + every file's SHA-256)
crakit verify --bundle ./release-bundle --pubkey ./keys/release.pub
```

## CRA Control Mapping

| Control ID | Check | What `crakit check` verifies |
| :--- | :--- | :--- |
| `CRA-ANNEX-I-SBOM` | Deterministic SBOM source | `Cargo.lock` v3/v4 parses cleanly into a dependency graph with `pkg:cargo/` PURLs and SHA-256 checksums. |
| `CRA-13.6` | Vulnerability disclosure | `SECURITY.md` exists in the repo root and `security_contact` is set in `crakit.toml`. |
| `CRA-13.8` | Security support window | `support_until` (`YYYY-MM-DD`) is declared and has not expired. |
| `CRA-ANNEX-I-SIG` | Signed release attestation | Validates configured `release_pubkey_hex` (64 hex chars). `crakit bundle` signs with domain prefix `CRAKIT-MANIFEST-V1\n` and `verify` uses strict Ed25519 checks. |
| `CRA-LIC` | Workspace license policy | Enforces `denied_licenses` and optional `allowed_licenses` on local workspace crates. |
| `CRA-ANNEX-I-VULN` | Advisory & VEX gate | Matches locked versions against offline OSV-style JSON advisories; OpenVEX-style `not_affected` statements only pass when paired with a justification or impact statement. |

## `TGWPKG01` OTA Package Support

When the `--artifact` passed to `crakit bundle` is a `TGWPKG01` signed OTA firmware package (from [`tgw-control-ota`](https://github.com/Ellops/tgw-control-ota) / [`tgw-studio`](https://github.com/Ellops/tgw-studio)), `crakit` automatically parses the embedded `TGW2` `OtaOffer` header, checks its CRC-16/CCITT-FALSE, and records `version_code`, `hw_rev`, image size, and digest inside `cra-manifest.json`. Plain ELF/bin firmware images work identically without the `tgwpkg` field.

## Measured Performance

Measured on `Windows 11` (AMD64), Python 3.12.10, best wall-clock time including process startup (5 runs per SBOM/`check`/`verify`, 3 runs per `bundle`, 64 KiB synthetic artifact). Full output is in [`bench/results.md`](bench/results.md).

| Workspace | Locked Packages | CycloneDX 1.5 | SPDX 2.3 | `check` | `bundle` (sign) | `verify` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `spikeguard` | 27 | 20.3 ms | 20.1 ms | 17.9 ms | 36.9 ms | 17.0 ms |
| `telemetry-node-esp32` | 34 | 20.3 ms | 20.4 ms | 17.5 ms | 36.6 ms | 17.2 ms |
| `tgw-control-ota` | 45 | 21.2 ms | 21.0 ms | 18.1 ms | 39.0 ms | 17.2 ms |
| `tgw-studio` | 476 | 35.9 ms | 40.0 ms | 32.1 ms | 110.2 ms | 24.6 ms |
| `crakit` | 154 | 35.1 ms | 25.3 ms | 19.3 ms | 48.6 ms | 17.3 ms |

Reproduce with `cargo build --release -j 2 && python bench/bench.py`.

## Workspace Layout

- `crates/crakit-core`: library (`#![forbid(unsafe_code)]`) — lockfile parser, CycloneDX 1.5 / SPDX 2.3 builders, policy + OSV/VEX evaluator, Ed25519 manifest signer/verifier, `TGWPKG01` header inspector, Markdown renderer.
- `crates/crakit-cli`: `crakit` binary (`init`, `keygen`, `sbom`, `check`, `bundle`, `verify`).

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Limits

- `crakit` is an engineering helper, **not legal advice** or a formal EU conformity-assessment certification.
- Parsing `Cargo.lock` directly avoids running `cargo`, which means **external crate licenses** are not read from the Cargo registry cache (`NOASSERTION` in SPDX); license policy enforcement currently covers local workspace crates declared in `Cargo.toml`.
- Advisory matching uses an offline JSON array (`--advisories osv.json`) with Cargo semver ranges rather than live RustSec/OSV network fetches.
- Release private keys are stored as hex files (`0600` on Unix); hardware security modules (HSM) and PKCS#11/KMS signers are not integrated yet.
- `Cargo.lock` v1/v2 and non-Cargo ecosystems (C/CMake, npm, Python) are out of scope in `0.1.0`.

## License

[MIT](LICENSE)
