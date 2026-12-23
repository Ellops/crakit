#!/usr/bin/env python3
"""Time the crakit commands on real projects. Nothing is written into the projects.

    cargo build --release
    python bench/bench.py --advisories osv/ path/to/project [more projects]

Prints a table with the median of RUNS runs, process start included.
"""
import argparse
import json
import os
import platform
import statistics
import subprocess
import tempfile
import time
from pathlib import Path

RUNS = 10
ROOT = Path(__file__).resolve().parent.parent
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target"))
CRAKIT = TARGET / "release" / ("crakit.exe" if os.name == "nt" else "crakit")


def run(*args, ok=(0,)):
    done = subprocess.run([CRAKIT, *args], capture_output=True, text=True, encoding="utf-8")
    if done.returncode not in ok:
        raise SystemExit(f"{args} exited with {done.returncode}: {done.stderr}")
    return done.stdout


def median_ms(command):
    times = []
    for i in range(RUNS):
        start = time.perf_counter()
        command(i)
        times.append((time.perf_counter() - start) * 1000)
    return f"{statistics.median(times):.0f} ms"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--advisories", type=Path, required=True, help="folder of OSV records")
    parser.add_argument("projects", type=Path, nargs="+")
    options = parser.parse_args()
    osv = options.advisories
    count = sum(1 for _ in osv.glob("*.json"))

    print(f"{platform.system()} {platform.release()}, {platform.processor()}. Median of {RUNS} runs,")
    print(f"process start included. The advisory folder has {count} files.\n")
    print("| Project | Locked crates | `sbom` | `check` | `check` with all advisories | `bundle` | `verify` |")
    print("| :--- | ---: | ---: | ---: | ---: | ---: | ---: |")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        run("keygen", "--out", tmp / "keys")
        firmware = tmp / "firmware.bin"
        firmware.write_bytes(os.urandom(1 << 20))
        for path in options.projects:
            name, project = path.resolve().name, ("--project", path)
            # 2 means that a check failed, which takes as long as passing.
            report = json.loads(run("check", "--json", *project, ok=(0, 2)))
            sign = ("--artifact", firmware, "--key", tmp / "keys/release.key", "--allow-failing")
            cells = [
                median_ms(lambda i: run("sbom", *project)),
                median_ms(lambda i: run("check", *project, ok=(0, 2))),
                median_ms(lambda i: run("check", *project, "--advisories", osv, ok=(0, 2))),
                median_ms(lambda i: run("bundle", *project, *sign, "--out", tmp / f"{name}-{i}")),
                median_ms(
                    lambda i: run(
                        "verify", "--bundle", tmp / f"{name}-{i}", "--pubkey", tmp / "keys/release.pub"
                    )
                ),
            ]
            print(f"| `{name}` | {report['package_count']} | {' | '.join(cells)} |", flush=True)


if __name__ == "__main__":
    main()
