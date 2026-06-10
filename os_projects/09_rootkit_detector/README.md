# 09 – Rootkit / Syscall Hijack Detector

Scans the running kernel for signs of rootkit injection.

## Build & Run
```bash
gcc -O2 -o detector src/detector.c
sudo ./detector          # Root gives full access to kallsyms
```

## Checks performed
1. **Syscall table**: Reads `/proc/kallsyms`, verifies `sys_call_table` address is in kernel text range
2. **Module list**: Scans `/proc/modules` for suspicious names, tiny modules, bad states
3. **Hidden processes**: Compares `/proc` PIDs vs `kill(pid, 0)` — discrepancy = hidden process
4. **Hook patterns**: Checks known hook targets for address anomalies in kallsyms
5. **Writable memory**: Audits `/proc/iomem` for unexpected tiny RAM regions
6. **Sysfs cross-check**: Verifies every `/proc/modules` entry has a `/sys/module/` entry
