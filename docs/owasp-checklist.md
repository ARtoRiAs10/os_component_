# OWASP checklist — OS Components

Checked 2026-12-14. ✅ addressed · ⚠️ partial · N/A.

## A01 Broken Access Control — ⚠️ by design: privileged tools (sniffer/firewall/hypervisor/container) require root/CAP_NET_RAW etc. Documented per-project; never run untrusted inputs (pcap files, disk images, rootfs tarballs) without treating parsers as exposed surface (06 fs_parser parses untrusted images — bounds-checked reads via must_read, still fuzz-worthy).
## A02 Cryptographic Failures — N/A (no crypto/secrets; no credentials in repo ✅)
## A03 Injection
| Shell injection via system() (kvstore mkdir) | ✅ fixed → mkdir(2) |
| shell=True on network commands (distributed node) | ✅ fixed → argv list, shell=False |
| bpftool/fw_ctl subprocess | ✅ argv-list, absolute path, ip parsed via inet_aton before use |
## A04 Insecure Design
| Unchecked fread/write (silent corruption) | ✅ must_read/checks throughout; -Wunused-result clean under -Werror |
| Sandbox escape surface (08) | ⚠️ whitelist seccomp + arch validation (existing design); demo-grade, not a security boundary product |
## A05 Security Misconfiguration
| Build hardening | ✅ -Werror, _FORTIFY_SOURCE=2, -fstack-protector-strong on all userspace C |
| Committed build artifacts | ✅ removed from git, gitignored |
## A06 Vulnerable Components — ✅ no third-party runtime deps in C projects; Python dev deps pinned + Dependabot/pip-audit in CI (bandit gate)
## A07 Auth Failures — N/A (no auth surface; distributed node trusts its LAN cluster by design — documented, do not expose beyond a trusted network)
## A08 Integrity Failures
| Parser robustness (fs images, packet/WASM files are untrusted input) | ⚠️ bounds-checked reads added; recommend fuzzing (libFuzzer/AFL) as follow-up before processing hostile images |
## A09 Logging/Monitoring — N/A (local CLI tools; detector prints findings to stdout)
## A10 SSRF — N/A (no network clients except raw-socket demos by design)
