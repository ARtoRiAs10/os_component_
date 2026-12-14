"""Build + demo benchmarks for the OS components (seeded, repeat-timed).

    python benchmarks/bench.py --json benchmarks/after.json

Times `make clean && make` per C project and runs the safe userspace demos.
Before-state facts live in benchmarks/before.json (recorded pre-upgrade).
"""

from __future__ import annotations

import argparse
import json
import os
import statistics
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROJECTS = os.path.join(ROOT, "os_projects")
BUILDABLE = [
    "01_tcp_ip_stack",
    "02_packet_sniffer",
    "04_disk_scheduler",
    "05_kv_storage_engine",
    "06_fs_parser",
    "08_seccomp_sandbox",
    "09_rootkit_detector",
    "10_kvm_hypervisor",
    "11_wasm_runtime",
    "14_container_runtime",
]
DEMOS = {"04_disk_scheduler": [], "05_kv_storage_engine": [], "11_wasm_runtime": []}


def _timed(fn, repeat):
    samples = []
    for _ in range(repeat):
        t0 = time.perf_counter()
        fn()
        samples.append(time.perf_counter() - t0)
    return round(statistics.mean(samples) * 1000, 2)  # ms


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repeat", type=int, default=3)
    ap.add_argument("--json", default=None)
    args = ap.parse_args()

    out: dict = {"builds": {}, "demos_ms": {}}
    for name in BUILDABLE:
        d = os.path.join(PROJECTS, name)

        def build(d=d):
            subprocess.run(["/usr/bin/make", "clean"], cwd=d, capture_output=True)  # noqa: S603,S607
            r = subprocess.run(["/usr/bin/make"], cwd=d, capture_output=True, timeout=300)  # noqa: S603,S607
            assert r.returncode == 0, r.stderr.decode()[-500:]

        out["builds"][name] = _timed(build, args.repeat)
    with tempfile.TemporaryDirectory() as tmp:
        for name, argv in DEMOS.items():
            binary = os.path.join(PROJECTS, name, argv[0] if argv else name.split("_", 1)[1])
            # binary names differ from dir suffixes; resolve via Makefile TARGET
            target = open(os.path.join(PROJECTS, name, "Makefile")).read()
            import re

            binary = os.path.join(PROJECTS, name, re.search(r"TARGET=(\S+)", target).group(1))
            out["demos_ms"][name] = _timed(
                lambda b=binary: subprocess.run([b], cwd=tmp, capture_output=True, timeout=120),  # noqa: S603 - built binary path
                args.repeat,
            )
    print(json.dumps(out, indent=2))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
