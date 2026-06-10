# 12 – Unikernel Architecture Compiler

Compiles an application + only the OS drivers it needs into a single bootable binary.

## Run (no build needed — pure Python)
```bash
# Demo mode: builds a complete hello-world unikernel
python3 src/unikernel_builder.py --demo

# Compile your app
python3 src/unikernel_builder.py --app myapp.c --output mykernel.elf

# Dry-run: just show generated code
python3 src/unikernel_builder.py --app myapp.c --dry-run

# Force specific drivers
python3 src/unikernel_builder.py --app myapp.c --drivers console,net,timer
```

## Boot the unikernel in QEMU
```bash
# Generated automatically:
./mykernel_run.sh

# Or manually:
qemu-system-x86_64 -kernel mykernel.elf -nographic -m 64M
```

## Pipeline
1. **Syscall Audit**: Scans C source for libc patterns → selects drivers
2. **Driver Selection**: console / net / disk / timer
3. **Code Generation**: Concatenates driver code + boot stub + app into one C file
4. **Compilation**: `gcc -ffreestanding -nostdlib` → bare-metal ELF
5. **Launch**: Generates QEMU command and shell script
