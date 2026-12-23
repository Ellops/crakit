# crakit

Checks a Rust project before a release, makes its SBOM, and signs the result. For products that fall under the EU Cyber Resilience Act (CRA), Regulation (EU) 2024/2847.

- **SBOM:** CycloneDX 1.6 and SPDX 2.3, made from `Cargo.lock`. The same input always gives the same bytes.
- **Check:** known vulnerabilities, disclosure policy, support period and release key. Exit code 2 stops a CI job.
- **Signed bundle:** firmware or binary, SBOMs and report in one folder, signed with Ed25519. Customers verify it offline.

It is one program that needs no Rust toolchain and no network. The code has no `unsafe`.

The reporting duties of the CRA (Art. 14) apply since 11 September 2026, the rest from 11 December 2027.

## Quickstart

```bash
cargo install --git https://github.com/Ellops/crakit crakit-cli

crakit init                    # writes crakit.toml; fill in what only you know
crakit keygen --out keys       # release.key stays secret, release.pub goes to customers

# All advisories for crates.io, from RustSec and GitHub (about 4 MB)
curl -LO https://storage.googleapis.com/osv-vulnerabilities/crates.io/all.zip
unzip -q all.zip -d osv

crakit sbom --out sbom.cyclonedx.json
crakit check --advisories osv --report report.md
crakit bundle --advisories osv --artifact firmware.bin --key keys/release.key --out release-1.0.0
crakit verify --bundle release-1.0.0 --pubkey keys/release.pub
```

## What `check` looks at

| Check | CRA | Fails when | Warns when |
| :--- | :--- | :--- | :--- |
| `sbom` | Annex I, Part II (1) | `Cargo.lock` is missing, damaged or out of date (exit code 1) | |
| `known-vulnerabilities` | Annex I, Part I (2)(a) | an advisory at or above `fail_on_severity` applies, or one without a severity | a lower or informational one applies, the newest advisory is older than 30 days, or no advisories were given |
| `disclosure` | Annex I, Part II (5), (6) | `SECURITY.md` is missing or empty | no contact is set |
| `support-period` | Art. 13(8) | support has ended, or is shorter than five years after `placed_on_market` without a reason | no end date is set |
| `release-key` | Annex I, Part II (7) | the pinned key is not valid | no key is pinned |

An unknown setting in `crakit.toml` is an error, so a typing mistake cannot switch a check off.

### Advisories

The first full check of this repository found two problems in its own dependencies:

| Advisory | Package | Severity | Result | Summary |
| :--- | :--- | :--- | :--- | :--- |
| RUSTSEC-2026-0543 | chrono 0.4.46 | unmaintained | warning | chrono is unmaintained |
| RUSTSEC-2026-0620 | curve25519-dalek 4.1.3 | not rated | **FAIL** | Scalar Multiplication Arithmetic Bug in AVX-512 Backend |

Both are gone: one crate was updated, the other replaced. When an update is not possible and the fault does not reach your product, an [OpenVEX](https://github.com/openvex/spec) document can say why. [`examples/openvex.json`](examples/openvex.json) does that for the second one. A statement counts only if it names your product or the crate, and gives a reason that the specification allows.

When something is unclear, `crakit` takes the careful side. A version range that it cannot read counts as affected, and a vulnerability that nobody has rated fails the check.

## The signed bundle

`bundle` runs the same checks and signs nothing if one fails (`--allow-failing` signs anyway, and the manifest says so). The folder has the artifact, both SBOMs, the report, the VEX document if there is one, `cra-manifest.json` with the SHA-256 of each file, and the signature in `cra-manifest.sig`.

`verify` checks the signature, every file, and that the folder has no other file.

If `release_pubkey_hex` is set in `crakit.toml`, no other key can sign. A `TGWPKG01` firmware package from [tgw-control-ota](https://github.com/Ellops/tgw-control-ota) or [tgw-studio](https://github.com/Ellops/tgw-studio) is checked against its own header first, and its version code and hardware revision go into the manifest.

## How it was tested

| Question | Compared with | Result |
| :--- | :--- | :--- |
| Does it find the right advisories? | `osv-scanner` 2.8.1 with the same database, on every version boundary in it | 24,647 crate versions, 16,390 affected, no difference |
| Are all shipped crates in the SBOM? | `cargo tree` on nine workspaces, `cargo-cyclonedx` 0.5.10 on four | none missing |
| Is the output the same everywhere? | Windows 11 and Debian 12, both formats, four projects | the same bytes |
| Are the SBOMs valid? | the validators of the CycloneDX and SPDX projects | 18 of 18, and CI repeats it for this repository |

## Speed

| Project | Locked crates | `sbom` | `check` | `check` with all advisories | `bundle` | `verify` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `spikeguard` | 27 | 23 ms | 22 ms | 993 ms | 40 ms | 20 ms |
| `tgw-control-ota` | 46 | 27 ms | 26 ms | 994 ms | 47 ms | 20 ms |
| `crakit` | 134 | 26 ms | 23 ms | 992 ms | 46 ms | 20 ms |
| `hookrelay` | 300 | 34 ms | 28 ms | 989 ms | 62 ms | 21 ms |
| `tgw-studio` | 476 | 41 ms | 28 ms | 992 ms | 73 ms | 21 ms |

Median of 10 runs on Windows 11 with a 1 MiB artifact, program start included. Reading the 3,363 advisory files takes most of the second. Repeat it with [`bench/bench.py`](bench/bench.py).

## Limits

- **Not legal advice.** The checks cover what can be read from a project. The CRA asks for much more, such as a risk assessment and technical documentation, and a passing check does not make a product conform.
- **Only Rust crates.** C libraries, the operating system and other languages are not in the SBOM. Neither is C code inside a `-sys` crate, although advisories for that crate are found.
- **More than one build needs.** `Cargo.lock` covers all platforms and all optional features, so the SBOM can list crates that a certain build leaves out. Build tools and macros are listed like any other crate. Crates used only by tests are left out, but their advisories still count.
- **No licences of external crates.** `Cargo.lock` does not have them. [`cargo-cyclonedx`](https://github.com/CycloneDX/cyclonedx-rust-cargo) writes them into the SBOM, and [`cargo-deny`](https://github.com/EmbarkStudios/cargo-deny) can enforce rules about them.
- **BSI TR-03183-2** asks for more than these SBOMs have, for example SPDX 3.0.1. `crakit` was not checked against it.
- **Keys are plain files.** There is no support for a hardware token or a key service.

## Development

`crates/crakit-core` is the library, `crates/crakit-cli` the program.

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

## License

[MIT](LICENSE)
