# Advanced OS Projects Collection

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
