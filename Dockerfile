# Build environment for all userspace C projects (kernel/eBPF targets need
# host headers/privileges and are excluded -- see docs/deployment.md).
FROM ubuntu:26.04 AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential gcc clang libpcap-dev libcap-dev python3 dosfstools e2fsprogs \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src/os_projects
COPY os_projects/ .
RUN for d in 01_tcp_ip_stack 02_packet_sniffer 04_disk_scheduler 05_kv_storage_engine \
             06_fs_parser 08_seccomp_sandbox 09_rootkit_detector 10_kvm_hypervisor \
             11_wasm_runtime 14_container_runtime; do \
      (cd $d && make) || exit 1; done
# Default command: show the built artifacts.
CMD ["bash", "-c", "ls -la /src/os_projects/*/!(*.md|Makefile) 2>/dev/null; find /src/os_projects -maxdepth 2 -type f -executable | sort"]
