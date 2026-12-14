"""OS Components — Streamlit playground (free Streamlit Cloud demo).

Interactive visual simulators for the C projects in os_projects/:
disk scheduling (04), packet inspection (01/02), KV/LSM storage (05),
seccomp filtering (08) and the WASM module format (11). These are
faithful Python mirrors of the C logic for teaching/visualization —
the real implementations build and run from each project's Makefile.
"""

import os
import re
import socket
import struct

import streamlit as st

st.set_page_config(page_title="OS Components Playground", layout="wide")
st.title("🧩 OS Components Playground")
st.caption("Interactive simulators for the C projects in os_projects/ — not just a catalog.")


# ── Disk scheduler (04) ──────────────────────────────────────────────────────
def _seek(order, head):
    total, cur = 0, head
    for cyl in order:
        total += abs(cyl - cur)
        cur = cyl
    return total


def fcfs(reqs, head):
    return list(reqs)


def sstf(reqs, head):
    pending, order, cur = list(reqs), [], head
    while pending:
        nxt = min(pending, key=lambda c: abs(c - cur))
        pending.remove(nxt)
        order.append(nxt)
        cur = nxt
    return order


def scan(reqs, head, max_cyl=199):
    up = sorted(r for r in reqs if r >= head)
    down = sorted((r for r in reqs if r < head), reverse=True)
    return up + ([max_cyl] if up and down else []) + down


def look(reqs, head):
    up = sorted(r for r in reqs if r >= head)
    down = sorted((r for r in reqs if r < head), reverse=True)
    return up + down


def cscan(reqs, head, max_cyl=199):
    up = sorted(r for r in reqs if r >= head)
    down = sorted(r for r in reqs if r < head)
    return up + ([max_cyl, 0] if down else []) + down


ALGOS = {"FCFS": fcfs, "SSTF": sstf, "SCAN": scan, "LOOK": look, "C-SCAN": cscan}


# ── Packet inspector (01/02) ─────────────────────────────────────────────────
def build_packet(src_ip, dst_ip, sport, dport, payload: bytes) -> bytes:
    eth = b"\xaa\xbb\xcc\xdd\xee\xff" + b"\x11\x22\x33\x44\x55\x66" + struct.pack("!H", 0x0800)
    tcp_len = 20 + len(payload)
    ip_total = 20 + tcp_len
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        ip_total,
        0x1234,
        0x4000,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 5 << 4, 0x18, 8192, 0, 0)
    return eth + ip_hdr + tcp_hdr + payload


def parse_packet(pkt: bytes) -> dict:
    ethertype = struct.unpack("!H", pkt[12:14])[0]
    ihl = (pkt[14] & 0x0F) * 4
    total = struct.unpack("!H", pkt[16:18])[0]
    protocol = pkt[23]
    src = socket.inet_ntoa(pkt[26:30])
    dst = socket.inet_ntoa(pkt[30:34])
    sport, dport = struct.unpack("!HH", pkt[14 + ihl : 18 + ihl])
    payload = pkt[14 + ihl + 20 : 14 + total]
    return {
        "EtherType": hex(ethertype),
        "IP header len": ihl,
        "Total length": total,
        "Protocol": f"{protocol} ({'TCP' if protocol == 6 else 'other'})",
        "Source IP": src,
        "Dest IP": dst,
        "Src port": sport,
        "Dst port": dport,
        "Payload": payload.decode("utf-8", errors="replace"),
        "Frame bytes": len(pkt),
    }


def hexdump(data: bytes) -> str:
    lines = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:04x}  {hexs:<47}  {text}")
    return "\n".join(lines)


# ── Seccomp filter (08) ──────────────────────────────────────────────────────
MINIMAL_ALLOW = {
    "read",
    "write",
    "close",
    "fstat",
    "mmap",
    "mprotect",
    "munmap",
    "brk",
    "rt_sigaction",
    "rt_sigprocmask",
    "rt_sigreturn",
    "ioctl",
    "pread64",
    "access",
    "arch_prctl",
    "exit",
    "exit_group",
    "getdents64",
    "lstat",
    "stat",
    "openat",
    "lseek",
    "getcwd",
    "getpid",
    "getuid",
    "getgid",
    "geteuid",
    "getegid",
    "set_tid_address",
    "set_robust_list",
    "prlimit64",
    "getrandom",
    "newfstatat",
    "fcntl",
}
NET_ALLOW = MINIMAL_ALLOW | {
    "socket",
    "connect",
    "sendto",
    "recvfrom",
    "recvmsg",
    "sendmsg",
    "getsockopt",
    "setsockopt",
    "getpeername",
    "getsockname",
    "poll",
    "select",
}
COMMON_SYSCALLS = sorted(
    MINIMAL_ALLOW
    | NET_ALLOW
    | {
        "execve",
        "fork",
        "clone",
        "kill",
        "ptrace",
        "mount",
        "unlink",
        "rename",
        "chmod",
        "chown",
        "reboot",
        "init_module",
        "socket",
        "connect",
        "sendto",
    }
)


def seccomp_verdict(profile: str, syscall: str, arch_ok: bool = True) -> str:
    if not arch_ok:
        return "KILL_PROCESS (arch check failed)"
    allowed = NET_ALLOW if profile == "net_restricted" else MINIMAL_ALLOW
    return "ALLOW" if syscall in allowed else "KILL_PROCESS (no matching ALLOW rule)"


# ── WASM inspector (11) ──────────────────────────────────────────────────────
WASM_SECTIONS = {
    1: "Type",
    2: "Import",
    3: "Function",
    4: "Table",
    5: "Memory",
    6: "Global",
    7: "Export",
    8: "Start",
    9: "Element",
    10: "Code",
    11: "Data",
}


def _leb128(data: bytes, pos: int):
    result, shift = 0, 0
    while True:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7


def builtin_wasm_bytes() -> bytes | None:
    path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "os_projects",
        "11_wasm_runtime",
        "src",
        "wasm_runtime.c",
    )
    if not os.path.exists(path):
        return None
    text = open(path, encoding="utf-8").read()
    m = re.search(r"builtin_wasm\[\] = \{(.*?)\};", text, re.S)
    if not m:
        return None
    values = []
    for match in re.finditer(r"0x[0-9a-fA-F]+|'(\\.|[^'])'", m.group(1)):
        tok = match.group(0)
        if tok.startswith("0x"):
            values.append(int(tok, 16))
        else:
            values.append(ord(tok[1:-1].encode().decode("unicode_escape")))
    return bytes(values)


def wasm_sections(data: bytes) -> list[dict]:
    assert data[:4] == b"\x00asm"
    pos, sections = 8, []
    while pos < len(data):
        sec_id = data[pos]
        size, pos2 = _leb128(data, pos + 1)
        sections.append(
            {"id": sec_id, "name": WASM_SECTIONS.get(sec_id, "?"), "size": size, "offset": pos}
        )
        pos = pos2 + size
    return sections


# ── KV store simulator (05) ──────────────────────────────────────────────────
def kv_state():
    if "kv_mem" not in st.session_state:
        st.session_state.kv_mem = {}
        st.session_state.kv_wal = []
        st.session_state.kv_sst = []  # list of dicts, newest last
    return st.session_state.kv_mem, st.session_state.kv_wal, st.session_state.kv_sst


tab_sched, tab_pkt, tab_kv, tab_sec, tab_wasm, tab_cat = st.tabs(
    [
        "Disk Scheduler",
        "Packet Inspector",
        "KV Store",
        "Seccomp Filter",
        "WASM Inspector",
        "Catalog",
    ]
)

with tab_sched:
    raw = st.text_input("Requests (comma-separated cylinders)", "98,183,37,122,14,124,65,67")
    head = st.number_input("Head position", min_value=0, max_value=199, value=53)
    if st.button("Run all algorithms"):
        try:
            reqs = [int(x) for x in raw.split(",") if x.strip()]
        except ValueError:
            st.error("Please enter comma-separated integers.")
            reqs = []
        for name, fn in ALGOS.items():
            order = fn(reqs, int(head))
            st.write(f"**{name}** — order {order} · total seek **{_seek(order, int(head))}**")
            st.bar_chart(order)

with tab_pkt:
    c1, c2, c3, c4 = st.columns(4)
    src_ip = c1.text_input("Source IP", "192.168.1.10")
    dst_ip = c2.text_input("Dest IP", "93.184.216.34")
    sport = c3.number_input("Src port", 1024, 65535, 54321)
    dport = c4.number_input("Dst port", 1, 65535, 443)
    payload_text = c1.text_input("Payload", "GET / HTTP/1.0\r\n\r\n")
    pkt = build_packet(src_ip, dst_ip, int(sport), int(dport), payload_text.encode())
    st.code(hexdump(pkt), language="text")
    st.write(parse_packet(pkt))

with tab_kv:
    mem, wal, ssts = kv_state()
    key = st.text_input("Key", "user:001", key="kv-key")
    value = st.text_input("Value", "Alice", key="kv-val")
    b1, b2, b3, b4 = st.columns(4)
    if b1.button("PUT"):
        mem[key] = value
        wal.append(f"PUT {key}={value}")
    got = None
    if b2.button("GET"):
        if key in mem:
            got = mem[key]
        else:
            for sst in reversed(ssts):
                if key in sst:
                    got = sst[key]
                    break
        st.write(f"{key} → {got if got is not None else '(not found)'}")
    if b3.button("DELETE"):
        mem[key] = None  # tombstone
        wal.append(f"DEL {key}")
    if b4.button("Flush memtable → L0 SSTable"):
        ssts.append(dict(mem))
        wal.append("FLUSH")
        mem.clear()
    st.write("**Memtable:**", mem or "_(empty)_")
    st.write("**SSTables (oldest → newest):**", ssts or "_(none)_")
    st.code("\n".join(wal[-12:]) or "(WAL empty)", language="text")

with tab_sec:
    profile = st.selectbox("Filter profile (sandbox.c)", ["minimal", "net_restricted"])
    syscall = st.selectbox("Syscall to test", COMMON_SYSCALLS)
    arch_ok = st.checkbox("x86_64 arch check passes", value=True)
    if st.button("Evaluate filter"):
        allowed = NET_ALLOW if profile == "net_restricted" else MINIMAL_ALLOW
        st.write(f"Allowlist size: **{len(allowed)}** syscalls")
        verdict = seccomp_verdict(profile, syscall, arch_ok)
        (st.success if verdict == "ALLOW" else st.error)(f"`{syscall}` → **{verdict}**")
    st.caption(
        "Mirrors minimal_filter[] / net_restricted_filter[] in sandbox.c "
        "(KILL_PROCESS = SECCOMP_RET_KILL_PROCESS)."
    )

with tab_wasm:
    data = builtin_wasm_bytes()
    if data is None:
        st.error("builtin_wasm not found in os_projects/11_wasm_runtime/src/wasm_runtime.c")
    else:
        st.write(f"Built-in module: **{len(data)} bytes**, magic `00 61 73 6d`, version 1")
        st.table(wasm_sections(data))
        st.caption(
            "Section sizes are parsed live from the C source — the upgrade "
            "fixed wrong section sizes that desynced the parser."
        )

with tab_cat:
    projects = [
        ("01 TCP/IP Stack", "Network", "Userspace TUN-based networking"),
        ("02 Packet Sniffer", "Network", "Raw sockets, packet parsing"),
        ("03 eBPF Firewall", "Network", "XDP programs + bpftool control"),
        ("04 Disk Scheduler", "Storage", "FCFS/SST/SCAN/C-SCAN — simulator above ↑"),
        ("05 KV Storage Engine", "Storage", "WAL + SSTables LSM — simulator above ↑"),
        ("06 FS Parser", "Storage", "FAT32/Ext2 on-disk structures"),
        ("07 LSM Module", "Security", "Linux Security Module hooks"),
        ("08 Seccomp Sandbox", "Security", "BPF syscall filtering — simulator above ↑"),
        ("09 Rootkit Detector", "Security", "/proc vs syscall cross-checks"),
        ("10 KVM Hypervisor", "Virtualization", "VT-x guests from userspace"),
        ("11 WASM Runtime", "Virtualization", "WASM subset interpreter — inspector above ↑"),
        ("12 Unikernel Compiler", "Experimental", "Python codegen to single-address-space C"),
        ("13 Distributed OS", "Experimental", "Node/FS/scheduler over sockets"),
        ("14 Container Runtime", "Bonus", "Namespaces + cgroups + chroot"),
    ]
    for i in range(0, len(projects), 3):
        cols = st.columns(3)
        for col, (name, cat, desc) in zip(cols, projects[i : i + 3], strict=False):
            with col:
                with st.container(border=True):
                    st.markdown(f"### {name}")
                    st.caption(cat)
                    st.write(desc)
    st.caption(
        "Build all: `bash os_projects/build_all.sh` · Privileged demos need "
        "root/hardware (see each README)."
    )
