# 04 – Disk I/O Scheduler

Simulates all major disk scheduling algorithms on a sample request workload.

## Build & Run
```bash
gcc -O2 -o scheduler src/scheduler.c
./scheduler
```

## Algorithms Implemented
| Algorithm | Description |
|-----------|-------------|
| FCFS      | First Come First Served |
| SSTF      | Shortest Seek Time First |
| SCAN      | Elevator (move to end, reverse) |
| C-SCAN    | Circular SCAN (jump back to 0) |
| LOOK      | Like SCAN but only to last request |
| C-LOOK    | Circular LOOK |
| Deadline  | EDF for urgent + SSTF for normal |
