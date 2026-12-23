#!/usr/bin/env python3
"""Measure real crakit CLI latency across local Rust workspaces.

Writes temporary SBOMs and bundles strictly into a temp directory so none of the
inspected repositories are modified.
"""
from __future__ import annotations

import json
import os
import platform
import subprocess
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GITHUB_ROOT = ROOT.parent

TARGETS = [
    ("spikeguard", GITHUB_ROOT / "spikeguard"),
    ("telemetry-node-esp32", GITHUB_ROOT / "telemetry" / "telemetry-node-esp32"),
    ("tgw-control-ota", GITHUB_ROOT / "telemetry" / "tgw-control-ota"),
    ("tgw-studio", GITHUB_ROOT / "telemetry" / "tgw-studio"),
    ("crakit", ROOT),
]

CRAKIT_BIN = Path(os.environ.get("CARGO_TARGET_DIR", r"D:\rust\target")) / "release" / (
    "crakit.exe" if os.name == "nt" else "crakit"
)


def time_cmd(args: list[str], runs: int = 5) -> float:
    best = float("inf")
    for _ in range(runs):
        t0 = time.perf_counter()
        proc = subprocess.run(args, capture_output=True, text=True, check=False)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        if proc.returncode not in (0, 2):
            raise RuntimeError(f"command failed ({proc.returncode}): {args}\n{proc.stderr}")
        if elapsed_ms < best:
            best = elapsed_ms
    return best


def main() -> None:
    if not CRAKIT_BIN.exists():
        raise SystemExit(f"missing release binary: {CRAKIT_BIN} (run cargo build --release -j 2)")

    rows: list[tuple[str, int, float, float, float, float, float]] = []
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        keys_dir = tmp / "keys"
        subprocess.run([str(CRAKIT_BIN), "keygen", "--out", str(keys_dir)], check=True, capture_output=True)
        priv_key = keys_dir / "release.key"
        pub_key = keys_dir / "release.pub"

        fake_fw = tmp / "firmware.bin"
        fake_fw.write_bytes(b"\xE9" + bytes(range(256)) * 256)  # 64 KiB synthetic artifact

        for name, path in TARGETS:
            if not (path / "Cargo.lock").is_file():
                continue
            cdx_out = tmp / f"{name}.cdx.json"
            spdx_out = tmp / f"{name}.spdx.json"
            bundle_dir = tmp / f"bundle-{name}"

            t_cdx = time_cmd([str(CRAKIT_BIN), "sbom", "--project", str(path), "--format", "cyclonedx", "--out", str(cdx_out)])
            pkg_count = len(json.loads(cdx_out.read_text(encoding="utf-8"))["components"])
            t_spdx = time_cmd([str(CRAKIT_BIN), "sbom", "--project", str(path), "--format", "spdx", "--out", str(spdx_out)])
            t_check = time_cmd([str(CRAKIT_BIN), "check", "--project", str(path), "--json"])
            t_bundle = time_cmd([
                str(CRAKIT_BIN), "bundle",
                "--project", str(path),
                "--artifact", str(fake_fw),
                "--key", str(priv_key),
                "--out", str(bundle_dir),
                "--support-until", "2029-12-31",
            ], runs=3)
            t_verify = time_cmd([
                str(CRAKIT_BIN), "verify",
                "--bundle", str(bundle_dir),
                "--pubkey", str(pub_key),
            ], runs=5)
            rows.append((name, pkg_count, t_cdx, t_spdx, t_check, t_bundle, t_verify))

    lines = [
        "# Measured Benchmarks — `crakit`",
        "",
        f"Measured on `{platform.system()} {platform.release()}` ({platform.machine()}), Python {platform.python_version()}.",
        "Best wall-clock time including process startup (5 runs per SBOM/check/verify, 3 runs per bundle, 64 KiB artifact).",
        "",
        "| Workspace | Locked Packages | CycloneDX 1.5 | SPDX 2.3 | `check` | `bundle` (sign) | `verify` |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, pkgs, t_cdx, t_spdx, t_check, t_bundle, t_verify in rows:
        lines.append(
            f"| `{name}` | {pkgs} | {t_cdx:.1f} ms | {t_spdx:.1f} ms | {t_check:.1f} ms | {t_bundle:.1f} ms | {t_verify:.1f} ms |"
        )
    lines.extend([
        "",
        "Reproduce with:",
        "",
        "```bash",
        "cargo build --release -j 2",
        "python bench/bench.py",
        "```",
        "",
    ])
    out_md = ROOT / "bench" / "results.md"
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
