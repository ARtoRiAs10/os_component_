# Advanced OS Projects Collection

> Production-grade upgraded (branch `production-grade-upgrade`): all 10
> userspace C projects now build **warning-free under `-Werror`** (seccomp
> sandbox and container runtime previously failed to build; the WASM
> built-in demo exited 1), committed binaries removed, shell-injection and
> unchecked-IO bugs fixed, 16 smoke/BDD/unit tests, CI + build-env Docker.
> Benchmarks: [BENCHMARKS.md](BENCHMARKS.md). License: **GNU GPL-3.0-or-later**
> (was MIT). Audit: [AUDIT.md](AUDIT.md).

## Benchmark results (before → after)

| Metric | Before | After |
|---|---|---|
| C projects building | 8/10 (30 warnings) | **10/10, 0 warnings (`-Werror`)** |
| WASM built-in demo | exits 1 (bad section sizes) | **executes `_start`, exit 0** |
| Tests | 0 | **16 passed** |
| Binaries committed to git | 8 ELFs | **0** (gitignored) |
| Shell-injection sinks | `system()` in kvstore, `shell=True` in node | **0** (`mkdir(2)`, argv-only exec) |

**X improved Y by doing Z:** seccomp sandbox 0→building (by removing the conflicting `<linux/signal.h>`); WASM demo broken→working (by correcting 4 hand-encoded section-size bytes); warnings 30→0 (by checked must_read/write discipline + format/signedness fixes); injection sinks 2→0 (by `mkdir(2)` and argv-list exec).

**Security:** privileged-by-design tools — see [docs/owasp-checklist.md](docs/owasp-checklist.md) and [SECURITY.md](SECURITY.md) before running anything as root.

**Deployment:** build-environment Docker image + native `make build` (no hosted service by design) — [docs/deployment.md](docs/deployment.md).

14 complete, working implementations of low-level systems programming projects.

## Projects Overview

| # | Project | Language | Category |
|---|---------|----------|----------|
| 01 | Userspace TCP/IP Stack | C | Network |
| 02 | Network Packet Sniffer | C | Network |
| 03 | eBPF Network Firewall | C | Network |
| 04 | Disk I/O Scheduler | C (kernel module) | Storage |
| 05 | Key-Value Storage Engine | C | Storage |
| 06 | FAT32/Ext2 FS Parser | C | Storage |
| 07 | Linux Security Module | C (kernel module) | Security |
| 08 | Seccomp Sandbox | C | Security |
| 09 | Rootkit Detector | C | Security |
| 10 | KVM Hypervisor | C | Virtualization |
| 11 | WASM Runtime | C | Virtualization |
| 12 | Unikernel Compiler | Python + C | Experimental |
| 13 | Distributed OS Prototype | Python | Experimental |
| 14 | Container Runtime | C | Bonus |

## System Requirements

- Linux kernel 5.x+ (Ubuntu 22.04 LTS recommended)
- GCC 11+, Clang 14+
- Python 3.10+
- Root/sudo access (for kernel modules, raw sockets, KVM)
- Packages: `sudo apt install build-essential linux-headers-$(uname -r) libpcap-dev clang llvm libbpf-dev libelf-dev zlib1g-dev python3-dev`
