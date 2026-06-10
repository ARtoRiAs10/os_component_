#!/bin/bash
# Build all projects that can be compiled on this machine
set -e
PASS=0; FAIL=0; SKIP=0

build_project() {
    local num="$1" name="$2" dir="$3"
    echo ""
    echo "═══════════════════════════════════════"
    echo "Building $num: $name"
    echo "═══════════════════════════════════════"
    cd "$dir"
    if make 2>&1; then
        echo "[OK] $name built successfully"
        PASS=$((PASS+1))
    else
        echo "[FAIL] $name build failed"
        FAIL=$((FAIL+1))
    fi
    cd - > /dev/null
}

BASE="$(cd "$(dirname "$0")" && pwd)"

echo "╔══════════════════════════════════════════╗"
echo "║  OS Projects — Build All                 ║"
echo "╚══════════════════════════════════════════╝"
echo ""
echo "Checking dependencies..."
apt list --installed 2>/dev/null | grep -E 'gcc|build-essential' | head -3

build_project "01" "TCP/IP Stack"        "$BASE/01_tcp_ip_stack"
build_project "02" "Packet Sniffer"      "$BASE/02_packet_sniffer"
build_project "04" "Disk Scheduler"      "$BASE/04_disk_scheduler"
build_project "05" "KV Storage Engine"   "$BASE/05_kv_storage_engine"
build_project "06" "FS Parser"           "$BASE/06_fs_parser"
build_project "08" "Seccomp Sandbox"     "$BASE/08_seccomp_sandbox"
build_project "09" "Rootkit Detector"    "$BASE/09_rootkit_detector"
build_project "10" "KVM Hypervisor"      "$BASE/10_kvm_hypervisor"
build_project "11" "WASM Runtime"        "$BASE/11_wasm_runtime"
build_project "14" "Container Runtime"   "$BASE/14_container_runtime"

echo ""
echo "── Skipping kernel modules (need kernel headers) ──"
echo "   07_lsm_module: sudo apt install linux-headers-\$(uname -r) && make"
echo ""
echo "── Python projects (no build needed) ──"
echo "   12_unikernel_compiler: python3 src/unikernel_builder.py --demo"
echo "   13_distributed_os:     python3 src/node.py --role master"
echo ""
echo "── eBPF (needs clang+libbpf) ──"
echo "   03_ebpf_firewall: sudo apt install clang libbpf-dev && make"
echo ""
echo "╔══════════════════════════════════════════╗"
echo "║  Build Summary: $PASS passed, $FAIL failed, $SKIP skipped"
echo "╚══════════════════════════════════════════╝"
