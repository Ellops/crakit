# Measured Benchmarks — `crakit`

Measured on `Windows 11` (AMD64), Python 3.12.10.
Best wall-clock time including process startup (5 runs per SBOM/check/verify, 3 runs per bundle, 64 KiB artifact).

| Workspace | Locked Packages | CycloneDX 1.5 | SPDX 2.3 | `check` | `bundle` (sign) | `verify` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `spikeguard` | 27 | 20.3 ms | 20.1 ms | 17.9 ms | 36.9 ms | 17.0 ms |
| `telemetry-node-esp32` | 34 | 20.3 ms | 20.4 ms | 17.5 ms | 36.6 ms | 17.2 ms |
| `tgw-control-ota` | 45 | 21.2 ms | 21.0 ms | 18.1 ms | 39.0 ms | 17.2 ms |
| `tgw-studio` | 476 | 35.9 ms | 40.0 ms | 32.1 ms | 110.2 ms | 24.6 ms |
| `crakit` | 154 | 35.1 ms | 25.3 ms | 19.3 ms | 48.6 ms | 17.3 ms |

Reproduce with:

```bash
cargo build --release -j 2
python bench/bench.py
```
