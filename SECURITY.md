# Security policy

Report privately via GitHub Security Advisories.

This is a collection of **privileged-by-design systems tools**: packet
capture (02), eBPF firewall (03), seccomp sandbox (08), rootkit detector
(09), KVM hypervisor (10) and a container runtime (14) require root/CAPs
or kernel features to *run*. Build-time they are ordinary C programs.
Key hardening in this upgrade: removed a `system()` shell-injection in the
KV store (now `mkdir(2)`), removed `shell=True` remote exec in the
distributed node (argv lists only), checked every read/write return,
`-Werror` + fortify + stack-protector builds. Do not run the privileged
demos on untrusted machines or with untrusted target binaries/images —
a sandbox/container runtime is an attack surface by definition.
Full checklist: docs/owasp-checklist.md
