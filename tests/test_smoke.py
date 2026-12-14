"""Smoke tests: run the unprivileged demos and check their output contracts."""

import os
import subprocess

import pytest

from tests.conftest import run


def test_disk_scheduler_demo(built):
    proc = run(built["04_disk_scheduler"])
    assert proc.returncode == 0
    assert "Disk I/O Scheduler" in proc.stdout
    assert "FCFS" in proc.stdout or "SCAN" in proc.stdout


def test_kvstore_put_get_demo(built, tmp_path):
    proc = run(built["05_kv_storage_engine"], cwd=str(tmp_path))
    assert proc.returncode == 0
    assert "[PUT]" in proc.stdout
    assert os.path.isdir(tmp_path / "kvdb")


def test_wasm_builtin_hello(built):
    proc = run(built["11_wasm_runtime"])
    assert proc.returncode == 0
    assert "WASM" in proc.stdout
    assert "Hello" in proc.stdout


def test_sandbox_allows_ls(built, tmp_path):
    proc = run(built["08_seccomp_sandbox"], "/bin/ls", str(tmp_path))
    assert proc.returncode == 0


def test_fs_parser_reads_ext2_image(built, tmp_path):
    img = tmp_path / "ext2.img"
    subprocess.run(
        ["mke2fs", "-q", "-b", "1024", "-F", str(img), "16384"],  # noqa: S607
        check=True,
        capture_output=True,
        timeout=120,
    )
    proc = run(built["06_fs_parser"], "ext2", str(img))
    assert proc.returncode == 0
    assert "Ext2 File System Parser" in proc.stdout
    assert "Inodes:" in proc.stdout


def test_detector_runs_checks(built):
    proc = run(built["09_rootkit_detector"])
    # Non-root runs exit 1 by design (limited checks); output contract holds.
    assert "Rootkit" in proc.stdout


def test_hypervisor_reports_kvm_state(built):
    proc = run(built["10_kvm_hypervisor"], timeout=20)
    assert proc.returncode in (0, 1)
    assert "KVM" in proc.stdout or "kvm" in proc.stdout.lower()


@pytest.mark.parametrize(
    "project,script",
    [
        ("12_unikernel_compiler", "unikernel_builder.py"),
        ("13_distributed_os", "node.py"),
        ("03_ebpf_firewall", "fw_ctl.py"),
    ],
)
def test_python_projects_help(project, script):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(root, "os_projects", project, "src", script)
    proc = subprocess.run(["python3", path, "--help"], capture_output=True, text=True, timeout=30)  # noqa: S607
    # fw_ctl prints usage manually and exits 1; argparse tools exit 0.
    assert proc.returncode in (0, 1)
    assert "usage" in (proc.stdout + proc.stderr).lower()


def test_streamlit_playground_algorithms():
    """The playground's scheduler functions match hand-computed orders."""
    import importlib.util

    streamlit = pytest.importorskip("streamlit")  # noqa: F841
    spec = importlib.util.spec_from_file_location(
        "playground",
        os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "streamlit_app.py"
        ),
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    reqs = [98, 183, 37, 122, 14, 124, 65, 67]
    assert mod.fcfs(reqs, 53) == reqs
    assert mod.sstf(reqs, 53) == [65, 67, 37, 14, 98, 122, 124, 183]
    assert mod._seek(mod.fcfs(reqs, 53), 53) == 640
    assert mod._seek(mod.sstf(reqs, 53), 53) == 236


def test_playground_simulator_functions():
    """Packet round-trip, seccomp verdicts, WASM section parse (mirrors)."""
    import importlib.util

    pytest.importorskip("streamlit")
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location(
        "playground", os.path.join(root, "streamlit_app.py")
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    pkt = mod.build_packet("192.168.1.10", "93.184.216.34", 54321, 443, b"hello-payload")
    parsed = mod.parse_packet(pkt)
    assert parsed["Source IP"] == "192.168.1.10" and parsed["Dest IP"] == "93.184.216.34"
    assert parsed["Src port"] == 54321 and parsed["Dst port"] == 443
    assert parsed["Payload"] == "hello-payload"
    assert "hello" in mod.hexdump(pkt)

    assert mod.seccomp_verdict("minimal", "read").startswith("ALLOW")
    assert mod.seccomp_verdict("minimal", "socket").startswith("KILL")
    assert mod.seccomp_verdict("net_restricted", "socket").startswith("ALLOW")
    assert mod.seccomp_verdict("minimal", "read", arch_ok=False).startswith("KILL")

    data = mod.builtin_wasm_bytes()
    assert data is not None and data[:4] == b"\x00asm"
    sections = mod.wasm_sections(data)
    names = [s["name"] for s in sections]
    assert names == ["Type", "Import", "Function", "Memory", "Export", "Code", "Data"]
