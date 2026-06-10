# 05 – LSM-Tree Key-Value Storage Engine

Full LSM-Tree engine with WAL, MemTable, SSTable flush, and compaction.

## Build & Run
```bash
gcc -O2 -o kvstore src/kvstore.c
./kvstore
```

## Features
- **WAL**: Crash recovery — all writes go to WAL before MemTable
- **MemTable**: In-memory sorted buffer (flushed to disk when full)
- **SSTable**: Immutable sorted files on disk (binary search for reads)
- **Compaction**: Merges two SSTables, removes tombstones
- **Tombstones**: Deletes write a special marker, removed at compaction

## API
```c
kv_put(key, value)   // Insert / update
kv_get(key)          // Lookup (memtable first, then SSTables newest→oldest)
kv_delete(key)       // Write tombstone
kv_scan(prefix)      // Iterate keys with given prefix
```
