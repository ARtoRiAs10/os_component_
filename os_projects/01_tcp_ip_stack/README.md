# 01 – Userspace TCP/IP Stack

Implements ARP, IPv4, ICMP and TCP entirely in userspace using a Linux TUN interface.

## Build
```bash
gcc -O2 -o tcpip_stack src/main.c -lpthread
```

## Setup & Run
```bash
# Create TUN interface (once per boot)
sudo ip tuntap add mode tun tun0
sudo ip addr add 10.0.0.1/24 dev tun0
sudo ip link set tun0 up

# Run the stack (10.0.0.2 = our virtual IP)
sudo ./tcpip_stack 10.0.0.2
```

## Test
```bash
# Ping our stack from the host
ping 10.0.0.2

# Try a TCP connect (stack responds with HTTP 200)
curl http://10.0.0.2/
```

## What it does
- Opens /dev/net/tun in TUN mode
- Reads raw Ethernet frames from the kernel
- Responds to ARP requests (announces its MAC)
- Responds to ICMP echo requests (ping)
- Handles TCP SYN → SYN-ACK handshake, receives data, sends HTTP 200
- All checksums computed manually
