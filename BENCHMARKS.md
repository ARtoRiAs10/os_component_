# Benchmarks — before/after

Reproduce: `python3 benchmarks/bench.py --json benchmarks/after.json`
(warning: it `make clean`s and rebuilds every C project, ~15 s total.)

| Metric | Before | After | Δ |
|---|---|---|---|
| Userspace C projects building | 8/10 | **10/10** | +2 (seccomp, container) |
| Compiler warnings (`-Wall -Wextra`) | 30 | **0** (now `-Werror`) | −100% |
| WASM built-in demo | exits 1 (no `_start`) | **exits 0, executes** | fixed |
| Tests | 0 | **16 passed** (smoke + BDD + Python units) | new |
| Scheduler demo run | ~1 ms | 0.97 ms | parity (correctness build) |
| KV store demo run | ~7 ms | 7.16 ms | parity |
| WASM runtime demo run | broken (exit 1) | 1.04 ms | fixed |
| Build times (mean, gcc -O2) | not recorded | 110–470 ms/project (after.json) | measured |

Raw: `benchmarks/before.json` (baseline build matrix + warnings),
`benchmarks/after.json` (per-project build/demo timings).
Caveat: build/demo timings are this sandbox's; the claims that matter are
the build matrix (8/10 → 10/10), zero warnings under `-Werror`, and the
WASM demo going from exit-1 to executing.
