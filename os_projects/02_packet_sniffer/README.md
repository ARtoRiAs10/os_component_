# 02 – Network Packet Sniffer

Raw-socket packet sniffer. No libpcap needed.

## Build
```bash
gcc -O2 -o sniffer src/sniffer.c
```

## Run
```bash
# Capture on all interfaces
sudo ./sniffer

# Capture on specific interface
sudo ./sniffer eth0
sudo ./sniffer wlan0
```

## Output
- Ethernet header (src/dst MAC, EtherType)
- IPv4/IPv6 headers (src/dst IP, TTL, protocol)
- TCP (ports, flags, seq/ack, window)
- UDP (ports, length)
- ICMP (type/code, id/seq)
- Hex + ASCII payload dump
