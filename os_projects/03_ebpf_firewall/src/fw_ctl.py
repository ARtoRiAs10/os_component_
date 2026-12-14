#!/usr/bin/env python3
"""
eBPF Firewall Controller
Manages the BPF maps: block/unblock IPs and ports, show stats.

Usage:
  sudo python3 fw_ctl.py block-ip   1.2.3.4
  sudo python3 fw_ctl.py unblock-ip 1.2.3.4
  sudo python3 fw_ctl.py block-port 23
  sudo python3 fw_ctl.py stats
"""

import socket
import struct
import subprocess
import sys

MAP_BLOCKED_IPS = "/sys/fs/bpf/blocked_ips"
MAP_BLOCKED_PORTS = "/sys/fs/bpf/blocked_ports"
MAP_FW_STATS = "/sys/fs/bpf/fw_stats_map"


def ip_to_bytes(ip_str):
    return socket.inet_aton(ip_str)


BPFTOOL = "/usr/sbin/bpftool"


def bpftool_map_update(map_path, key_hex, val_hex):
    subprocess.run(  # noqa: S603 - argv-list form, no shell
        [
            BPFTOOL,
            "map",
            "update",
            "pinned",
            map_path,
            "key",
            *key_hex.split(),
            "value",
            *val_hex.split(),
        ],
        check=True,
    )


def bpftool_map_delete(map_path, key_hex):
    subprocess.run(  # noqa: S603 - argv-list form, no shell
        [BPFTOOL, "map", "delete", "pinned", map_path, "key", *key_hex.split()],
        check=True,
    )


def bpftool_map_dump(map_path):
    result = subprocess.run(  # noqa: S603 - argv-list form, no shell
        [BPFTOOL, "map", "dump", "pinned", map_path, "--json"],
        capture_output=True,
        text=True,
    )
    return result.stdout


def ip_to_key_hex(ip_str):
    b = ip_to_bytes(ip_str)
    return " ".join(f"{x:02x}" for x in b)


def port_to_key_hex(port):
    b = struct.pack(">H", int(port))  # network byte order
    return " ".join(f"{x:02x}" for x in b)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    cmd = sys.argv[1]

    if cmd == "block-ip" and len(sys.argv) == 3:
        ip = sys.argv[2]
        print(f"[+] Blocking IP {ip}")
        bpftool_map_update(MAP_BLOCKED_IPS, ip_to_key_hex(ip), "01")
        print("Done.")

    elif cmd == "unblock-ip" and len(sys.argv) == 3:
        ip = sys.argv[2]
        print(f"[-] Unblocking IP {ip}")
        bpftool_map_delete(MAP_BLOCKED_IPS, ip_to_key_hex(ip))
        print("Done.")

    elif cmd == "block-port" and len(sys.argv) == 3:
        port = sys.argv[2]
        print(f"[+] Blocking port {port}")
        bpftool_map_update(MAP_BLOCKED_PORTS, port_to_key_hex(port), "01")
        print("Done.")

    elif cmd == "stats":
        print("=== Firewall Statistics ===")
        print(bpftool_map_dump(MAP_FW_STATS))

    elif cmd == "list-blocked":
        print("=== Blocked IPs ===")
        print(bpftool_map_dump(MAP_BLOCKED_IPS))
        print("=== Blocked Ports ===")
        print(bpftool_map_dump(MAP_BLOCKED_PORTS))

    else:
        print(__doc__)
        sys.exit(1)
