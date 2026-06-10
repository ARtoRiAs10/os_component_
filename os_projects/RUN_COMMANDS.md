# Quick Reference — All Run Commands

## Install Dependencies (Ubuntu/Debian)
```bash
sudo apt update
sudo apt install -y build-essential gcc clang llvm libbpf-dev \
  linux-headers-$(uname -r) python3 python3-pip \
  libpcap-dev dosfstools e2fsprogs qemu-system-x86
```

## Build Everything
```bash
bash build_all.sh
```

---

## 01 – Userspace TCP/IP Stack
```bash
cd 01_tcp_ip_stack && gcc -O2 -o tcpip_stack src/main.c -lpthread
sudo ip tuntap add mode tun tun0
sudo ip addr add 10.0.0.1/24 dev tun0
sudo ip link set tun0 up
sudo ./tcpip_stack 10.0.0.2
# Test from another terminal: ping 10.0.0.2
```

## 02 – Packet Sniffer
```bash
cd 02_packet_sniffer && gcc -O2 -o sniffer src/sniffer.c
sudo ./sniffer eth0          # capture on eth0
sudo ./sniffer               # capture on all interfaces
```

## 03 – eBPF Firewall
```bash
cd 03_ebpf_firewall
sudo apt install clang libbpf-dev llvm
clang -O2 -target bpf -I/usr/include/bpf -c src/firewall.bpf.c -o firewall.bpf.o
sudo ip link set dev eth0 xdp obj firewall.bpf.o sec xdp_firewall
sudo python3 src/fw_ctl.py block-ip 1.2.3.4
sudo python3 src/fw_ctl.py stats
sudo ip link set dev eth0 xdp off   # remove
```

## 04 – Disk Scheduler
```bash
cd 04_disk_scheduler && gcc -O2 -o scheduler src/scheduler.c
./scheduler
# Runs all algorithms on sample workload
```

## 05 – KV Storage Engine
```bash
cd 05_kv_storage_engine && gcc -O2 -o kvstore src/kvstore.c
./kvstore
# Creates ./kvdb/ directory with WAL and SSTables
```

## 06 – Filesystem Parser
```bash
cd 06_fs_parser && gcc -O2 -o fs_parser src/fs_parser.c

# Create FAT32 test image
mkdosfs -F 32 -C fat32.img 16384
sudo mount -o loop fat32.img /mnt && echo test | sudo tee /mnt/hello.txt && sudo umount /mnt
./fs_parser fat32 fat32.img

# Create Ext2 test image
mke2fs -b 1024 ext2.img 16384
./fs_parser ext2 ext2.img
```

## 07 – Linux Security Module (Kernel Module)
```bash
cd 07_lsm_module
sudo apt install linux-headers-$(uname -r) build-essential
make
sudo insmod mini_lsm.ko
dmesg | grep mini_lsm
cat /etc/shadow              # DENIED for non-root
sudo rmmod mini_lsm
```

## 08 – Seccomp Sandbox
```bash
cd 08_seccomp_sandbox && gcc -O2 -o sandbox src/sandbox.c
./sandbox /bin/ls /tmp       # Works
./sandbox /bin/cat /etc/hostname  # Works
./sandbox /bin/ping -c1 127.0.0.1  # KILLED by seccomp
```

## 09 – Rootkit Detector
```bash
cd 09_rootkit_detector && gcc -O2 -o detector src/detector.c
sudo ./detector              # Full scan (needs root for kallsyms)
./detector                   # Limited scan without root
```

## 10 – KVM Hypervisor
```bash
cd 10_kvm_hypervisor && gcc -O2 -o hypervisor src/hypervisor.c
ls -la /dev/kvm              # Check KVM available
sudo usermod -aG kvm $USER   # Add to kvm group (then re-login)
./hypervisor                 # Boots tiny guest, prints "Hello from Guest!"
```

## 11 – WASM Runtime
```bash
cd 11_wasm_runtime && gcc -O2 -o wasm_runtime src/wasm_runtime.c
./wasm_runtime               # Built-in hello world
./wasm_runtime program.wasm  # Run external .wasm file

# Generate test .wasm (requires wabt):
sudo apt install wabt
# See README for WAT example
```

## 12 – Unikernel Compiler
```bash
cd 12_unikernel_compiler
python3 src/unikernel_builder.py --demo             # Demo with built-in app
python3 src/unikernel_builder.py --app hello.c      # Your app
python3 src/unikernel_builder.py --demo --dry-run   # Preview generated code

# Boot in QEMU (after compilation):
qemu-system-x86_64 -kernel unikernel.elf -nographic -m 64M
```

## 13 – Distributed OS
```bash
cd 13_distributed_os

# Terminal 1 – Master node
python3 src/node.py --role master --port 9000

# Terminal 2 – Worker 1
python3 src/node.py --role worker --master 127.0.0.1:9000 --port 9001

# Terminal 3 – Worker 2
python3 src/node.py --role worker --master 127.0.0.1:9000 --port 9002

# Terminal 4 – Cluster shell
python3 src/node.py --shell --master 127.0.0.1:9000

# Shell commands:
# cluster$ status
# cluster$ exec hostname
# cluster$ put mykey myvalue
# cluster$ get mykey
# cluster$ ls /
```

## 14 – Container Runtime
```bash
cd 14_container_runtime && gcc -O2 -o container src/container.c

# Create minimal rootfs
bash scripts/make_rootfs.sh /tmp/myroot

# Run container
sudo ./container run /tmp/myroot /bin/sh

# With resource limits
sudo ./container run --mem 64m --cpu 50 --name mybox /tmp/myroot /bin/sh

# Run a command
sudo ./container run /tmp/myroot /bin/sh -c 'echo hello; id; hostname; ps'
```
