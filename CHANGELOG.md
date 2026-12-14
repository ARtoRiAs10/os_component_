# Changelog

## [1.0.0] — production-grade upgrade (branch `production-grade-upgrade`)
### Changed (breaking)
- **License: MIT → GNU GPL-3.0-or-later.**
- Committed ELF binaries removed from git (build artifacts now gitignored; `make` rebuilds).
- All userspace C builds now `-Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong`.
- Distributed node exec: network commands run as argv lists (`shell=False`) — shell pipes/chaining no longer supported.
### Fixed
- Seccomp sandbox header conflicts; WASM built-in module section sizes (demo now executes).
- Container runtime `-lcap` linkage + libcap-dev dependency.
- KV store `system()` shell injection → `mkdir(2)`; checked reads (`must_read`) replacing silent short-read corruption; 30 compiler warnings → 0.
### Added
- 16 tests (C smoke + BDD + Python units), root Makefile, CI (build+smoke+lint+bandit+docker), build-env Dockerfile, benchmarks.
