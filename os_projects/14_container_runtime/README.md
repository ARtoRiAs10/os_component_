# 14 – Container Runtime

Full container implementation using Linux namespaces and cgroups — like a mini Docker.

## Build
```bash
gcc -O2 -o container src/container.c
```

## Create a minimal rootfs
```bash
bash scripts/make_rootfs.sh /tmp/myroot
```

## Run a container
```bash
# Basic container with shell
sudo ./container run /tmp/myroot /bin/sh

# With resource limits
sudo ./container run --mem 64m --cpu 50 --name mybox /tmp/myroot /bin/sh

# Run a command directly
sudo ./container run /tmp/myroot /bin/sh -c 'echo hello; id; hostname; ps'
```

## Namespaces created
| Namespace | Flag | Effect |
|-----------|------|--------|
| PID | `CLONE_NEWPID` | Isolated process tree (PID 1 inside) |
| Mount | `CLONE_NEWNS` | Isolated filesystem view + chroot |
| UTS | `CLONE_NEWUTS` | Isolated hostname |
| IPC | `CLONE_NEWIPC` | Isolated semaphores/shared mem |
| Network | `CLONE_NEWNET` | Isolated network stack |
| User | `CLONE_NEWUSER` | Run as root inside, unprivileged outside |

## cgroup limits (v1)
- `--mem 64m` → `/sys/fs/cgroup/memory/mycontainer/memory.limit_in_bytes`
- `--cpu 50`  → `/sys/fs/cgroup/cpu/mycontainer/cpu.cfs_quota_us` (50ms per 100ms)
