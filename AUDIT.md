# Audit — OS Components (production-grade upgrade, 2026-12-14)

## Detection
**Module J (embedded/systems) + systems/networking collection**: 14
low-level projects (C mostly, 3 Python) under `os_projects/` — TCP/IP stack,
sniffer, eBPF firewall, disk scheduler, KV/LSM storage, FS parser, LSM,
seccomp sandbox, rootkit detector, KVM hypervisor, WASM runtime, unikernel
compiler (Python), distributed OS prototype (Python), container runtime.
Committed ELF binaries for 8 projects. License was MIT → **GPL-3.0-or-later**
per instruction.

## Baseline (before, commit `2b385ee`, gcc 13.3 in sandbox)
| Check | Result |
|---|---|
| Userspace C builds (10 projects) | **8/10 pass, 30 warnings**; `08_seccomp_sandbox` **fails** (11 errors: `<linux/signal.h>` vs glibc `sigaction` conflicts); `14_container_runtime` **fails** (`sys/capability.h` missing — and Makefile never linked `-lcap`) |
| `11_wasm_runtime` built-in demo | **exits 1**: "No _start/main export found" — hand-encoded module has wrong section-size bytes (type 13≠12, import 39≠34, code 39≠29, data 23≠25), parser desyncs before exports |
| Tests | **0** (two ad-hoc `make test` targets needing sudo/wat2wasm) |
| Binaries in git | 8 committed ELF executables |
| KV store | `system("mkdir -p %s")` with a path — shell command injection surface; unchecked fread/ftruncate everywhere (silent corruption on short reads) |
| Distributed node (Python) | `subprocess.run(cmd, shell=True)` on network-supplied commands (remote code execution by design, no constraints) |
| CI/packaging | nested per-project Makefiles only; `build_all.sh` continues past failures silently in summary counts |

## Fixes
| # | Finding | Fix |
|---|---|---|
| 1 | Seccomp sandbox header conflicts | Dropped `<linux/signal.h>` (glibc `signal.h` is the right header for its `sigaction` use) |
| 2 | WASM built-in module section sizes wrong | Corrected 4 size bytes (12/34/29/25, body 27); demo now executes `_start` and exits 0 |
| 3 | Container runtime missing libcap link/dependency | `-lcap` in Makefile; `libcap-dev` documented + in CI/Docker build env |
| 4 | KV `system()` injection + unchecked reads | `mkdir(2)` directly; `must_read()` helper refuses short reads (fatal with message) in kvstore/fs_parser/wasm; checked `ftruncate` |
| 5 | 30 compiler warnings across projects | All fixed to compile under `-Wall -Wextra **-Werror** -D_FORTIFY_SOURCE=2 -fstack-protector-strong` (checked writes, signedness, bounded formats, unused params) |
| 6 | Distributed node `shell=True` on network commands | argv-list execution via `shlex.split`, `shell=False` (pipes/chaining intentionally unsupported); predictable `/tmp/cluster_node_<id>` → `mkdtemp` |
| 7 | Committed binaries | Removed from git; `.gitignore` covers artifacts + `kvdb/` |
| 8 | No tests/CI | Root CI builds all 10 userspace projects `-Werror`, runs smoke/BDD/unit suite (16 tests), Python lint+bandit; build-env Dockerfile |

## Not tested / limits (honest)
- Kernel module (07), eBPF program load (03), KVM hypervisor run, TUN TCP/IP
  (01), sniffer capture (02), container run (14) need privileges/hardware
  unavailable in CI/sandbox — they **build** (or are documented-only where
  headers are absent) but were not executed. Their READMEs state sudo needs.
- `build_all.sh` still attempts kernel/eBPF projects only when deps exist;
  CI covers the 10 userspace builds + smoke subset.
- Detector exits 1 without root by design (limited checks) — smoke asserts output, not exit 0.

## Gates after
builds **10/10 -Werror clean** | tests **16 passed** (smoke+BDD+Python units) |
ruff **clean** | bandit **clean** (with justified noqa for argv-only exec) |
benchmarks in BENCHMARKS.md (build+demo timings, before/after build matrix)
