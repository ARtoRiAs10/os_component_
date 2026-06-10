# 08 – Seccomp Sandbox

Restricts child process syscalls via BPF filter. Kills process on violation with SIGSYS.

## Build & Run
```bash
gcc -O2 -o sandbox src/sandbox.c

# Allowed: read-only fs ops
./sandbox /bin/ls /tmp
./sandbox /bin/cat /etc/hostname

# KILLED: ping needs raw socket (not in whitelist)
./sandbox /bin/ping -c1 127.0.0.1

# Network-restricted mode: allows TCP sockets
./sandbox --net /usr/bin/curl http://example.com
```

## How it works
1. Forks a child process
2. Child installs a SIGSYS signal handler
3. Child calls `prctl(PR_SET_NO_NEW_PRIVS)` — prevents privilege escalation
4. Child installs BPF filter via `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ...)`
5. Any syscall NOT in the whitelist → kernel sends SIGSYS → child dies
6. Parent waits and reports exit status
