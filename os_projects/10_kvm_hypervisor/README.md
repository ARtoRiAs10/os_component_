# 10 – Minimal KVM Hypervisor

Full userspace Type-2 hypervisor using the Linux KVM API.

## Prerequisites
```bash
# Check KVM availability
ls -la /dev/kvm
grep -E 'vmx|svm' /proc/cpuinfo

# Add to kvm group
sudo usermod -aG kvm $USER
```

## Build & Run
```bash
gcc -O2 -o hypervisor src/hypervisor.c
./hypervisor
```

## What happens
1. Opens `/dev/kvm`
2. Creates a VM with `KVM_CREATE_VM`
3. mmaps 1MB as guest RAM
4. Loads a tiny 16-bit x86 binary into guest memory
5. Creates a vCPU with `KVM_CREATE_VCPU`
6. Sets up registers for 16-bit real mode (CS:IP = 0:0x1000)
7. Enters `KVM_RUN` loop
8. Guest sends characters via I/O port 0xE9 (QEMU debug port)
9. Host exit handler prints them → "Hello from Guest!"
10. Guest executes `HLT` → `KVM_EXIT_HLT` → loop exits
