# Deployment — OS Components

This is **not a hosted service** — it's a set of low-level tools/libraries
that run on a Linux host you control. "Deployment" here means: reproducible
build environment + tagged release binaries.

## Build environment (Docker)
```bash
docker build -t os-components-build .
docker run --rm os-components-build   # builds all 10 userspace projects, lists artifacts
```
The image installs gcc/clang/libpcap/libcap and builds with
`-Werror -D_FORTIFY_SOURCE=2 -fstack-protector-strong`.

## Native build (Ubuntu/Debian)
```bash
sudo apt install -y build-essential libcap-dev libpcap-dev dosfstools e2fsprogs
make build && make test
```

## Per-project runtime requirements (unchanged, now documented in AUDIT)
01 TUN+root · 02 CAP_NET_RAW/root · 03 clang+libbpf+root (XDP) · 07 kernel
headers+root (module — not built in CI) · 10 /dev/kvm + VT-x/AMD-V ·
14 root + namespaces/cgroups. 04/05/06/08/09/11/12/13 run unprivileged.

## Releases
Tag `v*` → build the Docker image and attach tarballs of the built
binaries to the GitHub release (manual step documented here; binaries are
never committed to git).
