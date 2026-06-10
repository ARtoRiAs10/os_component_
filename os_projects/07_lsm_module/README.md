# 07 – Mini Linux Security Module (LSM)

Custom kernel security module intercepting file opens, execve, and socket creation.

## Requirements
```bash
sudo apt install linux-headers-$(uname -r) build-essential
```

## Build
```bash
make
```

## Load / Test / Remove
```bash
sudo insmod mini_lsm.ko
dmesg | grep mini_lsm      # See LSM messages
cat /etc/shadow             # DENIED for non-root
/tmp/test_exec              # DENIED - blocked dir
sudo rmmod mini_lsm
```

## Policies enforced
1. `file_open`: Deny access to `/etc/shadow` for non-root users
2. `bprm_check_security`: Deny execution of anything in `/tmp/`
3. `socket_create`: Deny `SOCK_RAW` sockets for non-root; log all socket creation
