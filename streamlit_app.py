"""OS Components — Streamlit playground (free Streamlit Cloud demo).

Interactive disk-scheduler visualizer (Python reimplementation of the
algorithms demonstrated by 04_disk_scheduler in C) + project catalog.
The C projects themselves build/run per their READMEs (make build).
"""
import streamlit as st

st.set_page_config(page_title="OS Components Playground", layout="wide")
st.title("🧩 OS Components Playground")
st.caption("Disk scheduling simulator + project catalog. The real implementations are in os_projects/ (C).")


def _seek(order, head):
    total, cur = 0, head
    for cyl in order:
        total += abs(cyl - cur)
        cur = cyl
    return total


def fcfs(reqs, head):
    return list(reqs)


def sstf(reqs, head):
    pending = list(reqs)
    order, cur = [], head
    while pending:
        nxt = min(pending, key=lambda c: abs(c - cur))
        pending.remove(nxt)
        order.append(nxt)
        cur = nxt
    return order


def scan(reqs, head, max_cyl=199):
    up = sorted(r for r in reqs if r >= head)
    down = sorted((r for r in reqs if r < head), reverse=True)
    return up + ([max_cyl] if up else []) + down if down else up


def look(reqs, head):
    up = sorted(r for r in reqs if r >= head)
    down = sorted((r for r in reqs if r < head), reverse=True)
    return up + down


def cscan(reqs, head, max_cyl=199):
    up = sorted(r for r in reqs if r >= head)
    down = sorted(r for r in reqs if r < head)
    return up + ([max_cyl, 0] if down else []) + down


ALGOS = {"FCFS": fcfs, "SSTF": sstf, "SCAN": scan, "LOOK": look, "C-SCAN": cscan}

tab_sched, tab_catalog = st.tabs(["Disk Scheduler", "Project Catalog"])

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

with tab_catalog:
    st.markdown("""
| # | Project | What it demonstrates |
|---|---------|----------------------|
| 01 | TCP/IP Stack | Userspace TUN-based networking |
| 02 | Packet Sniffer | Raw sockets, packet parsing |
| 03 | eBPF Firewall | XDP programs + bpftool control |
| 04 | Disk Scheduler | FCFS/SST/SCAN/C-SCAN (visualized above) |
| 05 | KV Storage Engine | WAL + SSTables, LSM design |
| 06 | FS Parser | FAT32/Ext2 on-disk structures |
| 07 | LSM Module | Linux Security Module hooks |
| 08 | Seccomp Sandbox | BPF syscall filtering |
| 09 | Rootkit Detector | /proc vs syscall cross-checks |
| 10 | KVM Hypervisor | VT-x guests from userspace |
| 11 | WASM Runtime | Interpreter for a WebAssembly subset |
| 12 | Unikernel Compiler | Python codegen to single-address-space C |
| 13 | Distributed OS | Node/FS/scheduler over sockets |
| 14 | Container Runtime | namespaces + cgroups + chroot |

Build everything: `make build` (see README). Privileged demos need root/hardware — details in each project's README.
""")
