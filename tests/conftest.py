import os
import subprocess

import pytest

PROJECTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "os_projects")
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
BINARIES = {
    "01_tcp_ip_stack": "tcpip_stack",
    "02_packet_sniffer": "sniffer",
    "04_disk_scheduler": "scheduler",
    "05_kv_storage_engine": "kvstore",
    "06_fs_parser": "fs_parser",
    "08_seccomp_sandbox": "sandbox",
    "09_rootkit_detector": "detector",
    "10_kvm_hypervisor": "hypervisor",
    "11_wasm_runtime": "wasm_runtime",
    "14_container_runtime": "container",
}


@pytest.fixture(scope="session")
def built():
    """Build every userspace C project once (-Werror clean required)."""
    paths = {}
    for name in BUILDABLE:
        d = os.path.join(PROJECTS, name)
        subprocess.run(["make", "clean"], cwd=d, capture_output=True)  # noqa: S607 - test harness
        proc = subprocess.run(["make"], cwd=d, capture_output=True, text=True, timeout=180)  # noqa: S607
        assert proc.returncode == 0, f"{name} build failed:\n{proc.stdout}\n{proc.stderr}"
        assert "warning:" not in proc.stderr, f"{name} built with warnings:\n{proc.stderr}"
        paths[name] = os.path.join(d, BINARIES[name])
    return paths


def run(binary, *args, cwd=None, timeout=30):
    return subprocess.run([binary, *args], cwd=cwd, capture_output=True, text=True, timeout=timeout)
