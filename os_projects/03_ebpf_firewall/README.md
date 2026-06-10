# 03 – eBPF XDP Network Firewall

Kernel-level packet filter using eBPF/XDP. Runs inside the kernel before the network stack.

## Dependencies
```bash
sudo apt install clang llvm libbpf-dev linux-tools-$(uname -r)
```

## Build
```bash
clang -O2 -target bpf -I/usr/include/bpf -c src/firewall.bpf.c -o firewall.bpf.o
```

## Load onto interface
```bash
# Attach to eth0
sudo ip link set dev eth0 xdp obj firewall.bpf.o sec xdp_firewall

# Pin maps to filesystem for management
sudo mount -t bpf bpf /sys/fs/bpf/
sudo bpftool map pin name blocked_ips   /sys/fs/bpf/blocked_ips
sudo bpftool map pin name blocked_ports /sys/fs/bpf/blocked_ports
sudo bpftool map pin name fw_stats_map  /sys/fs/bpf/fw_stats_map
```

## Control
```bash
sudo python3 src/fw_ctl.py block-ip   1.2.3.4     # Block source IP
sudo python3 src/fw_ctl.py unblock-ip 1.2.3.4     # Unblock
sudo python3 src/fw_ctl.py block-port 23           # Block Telnet
sudo python3 src/fw_ctl.py stats                   # Show pass/drop counts
sudo python3 src/fw_ctl.py list-blocked            # Show all rules
```

## Remove firewall
```bash
sudo ip link set dev eth0 xdp off
```
