# Contributing

```bash
sudo apt install -y build-essential libcap-dev libpcap-dev dosfstools e2fsprogs
make build        # all userspace C projects, -Werror clean
make test         # pytest smoke/BDD/unit suite (builds projects via fixtures)
make lint         # ruff over the Python components + tests
```

Rules: warnings are errors (`-Werror`) — fix, don't suppress, except
documented justified `noqa` (argv-only subprocess, intentional binds).
Never commit binaries or `kvdb/` data. Privileged demos (01/02/03/07/10/14
run modes) must stay clearly labelled with their sudo/hardware needs.
Checked-return discipline: `fread`/`write`/`ftruncate` results are always handled.
