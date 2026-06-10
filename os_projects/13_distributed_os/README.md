# 13 – Distributed OS Prototype

Makes a cluster of machines look like a single OS (Plan 9 / Amoeba inspired).

## Run (pure Python, no build needed)
```bash
# Terminal 1: Start master node
python3 src/node.py --role master --port 9000

# Terminal 2: Start worker 1
python3 src/node.py --role worker --master 127.0.0.1:9000 --port 9001

# Terminal 3: Start worker 2
python3 src/node.py --role worker --master 127.0.0.1:9000 --port 9002

# Terminal 4: Open cluster shell
python3 src/node.py --shell --master 127.0.0.1:9000
```

## Cluster Shell Commands
```
cluster$ status               # Show all nodes, load, alive status
cluster$ exec hostname        # Run on least-loaded worker
cluster$ exec uname -a        # Transparent remote execution
cluster$ put config "value"   # Store in distributed memory
cluster$ get config           # Read from distributed memory
cluster$ ls /                 # List cluster filesystem
cluster$ cat /etc/hostname    # Read remote file
cluster$ write /tmp/x hello   # Write to cluster filesystem
```

## Features
- **Work-stealing scheduler**: Routes tasks to least-loaded worker
- **Distributed memory**: Shared key-value store across all nodes
- **Virtual filesystem**: Unified namespace spanning all nodes
- **Heartbeat**: Master tracks worker health every 3s
- **Cluster shell**: Single unified interface to the whole cluster
