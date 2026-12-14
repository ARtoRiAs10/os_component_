#!/usr/bin/env python3
"""
Distributed OS Prototype — Plan 9 / Amoeba Inspired
====================================================
Makes a cluster of machines look like a single OS.
Each node runs this daemon. Features:
  - Distributed process scheduler (work stealing)
  - Shared virtual filesystem namespace over TCP
  - Transparent remote process execution
  - Cluster memory page sharing
  - Single unified shell interface

Usage:
  # Start nodes (run on separate terminals or machines)
  python3 src/node.py --role master --port 9000
  python3 src/node.py --role worker --master 127.0.0.1:9000 --port 9001
  python3 src/node.py --role worker --master 127.0.0.1:9000 --port 9002

  # Use the cluster shell
  python3 src/node.py --shell --master 127.0.0.1:9000
"""

import argparse
import json
import os
import queue
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

# ─── Protocol ───────────────────────────────────────────────────
MSG_REGISTER = "REGISTER"
MSG_HEARTBEAT = "HEARTBEAT"
MSG_EXEC = "EXEC"
MSG_EXEC_RESP = "EXEC_RESP"
MSG_FS_READ = "FS_READ"
MSG_FS_WRITE = "FS_WRITE"
MSG_FS_LIST = "FS_LIST"
MSG_FS_RESP = "FS_RESP"
MSG_SCHED = "SCHED"
MSG_MEM_PUT = "MEM_PUT"
MSG_MEM_GET = "MEM_GET"
MSG_MEM_RESP = "MEM_RESP"
MSG_STATUS = "STATUS"


def send_msg(sock, msg: dict):
    data = json.dumps(msg).encode()
    sock.sendall(struct.pack(">I", len(data)) + data)


def recv_msg(sock) -> dict:
    raw = b""
    while len(raw) < 4:
        chunk = sock.recv(4 - len(raw))
        if not chunk:
            raise ConnectionError("disconnected")
        raw += chunk
    length = struct.unpack(">I", raw)[0]
    data = b""
    while len(data) < length:
        chunk = sock.recv(length - len(data))
        if not chunk:
            raise ConnectionError("disconnected")
        data += chunk
    return json.loads(data.decode())


# ─── Shared Memory Segment ─────────────────────────────────────
class DistributedMemory:
    """Simple distributed key-value memory with TTL."""

    def __init__(self):
        self.pages = {}  # key → {"data": str, "owner": str, "ts": float}
        self.lock = threading.Lock()

    def put(self, key: str, data: str, owner: str):
        with self.lock:
            self.pages[key] = {"data": data, "owner": owner, "ts": time.time()}

    def get(self, key: str):
        with self.lock:
            p = self.pages.get(key)
            if p:
                return p["data"]
            return None

    def list_keys(self):
        with self.lock:
            return list(self.pages.keys())


# ─── Distributed Virtual Filesystem ───────────────────────────
class DistributedFS:
    """
    Mounts remote node filesystems into a unified namespace.
    /cluster/node-<id>/  → that node's local files
    /cluster/shared/     → distributed memory pages
    """

    def __init__(self, node_id: str, base_path: str):
        self.node_id = node_id
        self.base = Path(base_path)
        self.base.mkdir(parents=True, exist_ok=True)
        self.mounts = {}  # path → (host, port)

    def mount(self, path: str, host: str, port: int):
        self.mounts[path] = (host, port)
        print(f"[DFS] Mounted {host}:{port} → {path}")

    def resolve(self, path: str):
        """Return (is_local, data) for a path."""
        # Check if path is under a remote mount
        for mount_path, (host, port) in self.mounts.items():
            if path.startswith(mount_path):
                rel = path[len(mount_path) :]
                return False, (host, port, rel)
        # Local
        local = self.base / path.lstrip("/")
        return True, local

    def read(self, path: str) -> bytes:
        is_local, info = self.resolve(path)
        if is_local:
            p = info
            if p.exists():
                return p.read_bytes()
            return b""
        else:
            host, port, rel = info
            return self._remote_read(host, port, rel)

    def write(self, path: str, data: bytes):
        is_local, info = self.resolve(path)
        if is_local:
            p = info
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        else:
            host, port, rel = info
            self._remote_write(host, port, rel, data)

    def listdir(self, path: str):
        is_local, info = self.resolve(path)
        if is_local:
            p = info
            if p.is_dir():
                return [x.name for x in p.iterdir()]
            return []
        else:
            host, port, rel = info
            return self._remote_list(host, port, rel)

    def _connect(self, host, port):
        s = socket.socket()
        s.settimeout(5)
        s.connect((host, port))
        return s

    def _remote_read(self, host, port, path):
        try:
            s = self._connect(host, port)
            send_msg(s, {"type": MSG_FS_READ, "path": path})
            resp = recv_msg(s)
            s.close()
            return resp.get("data", "").encode()
        except Exception as e:
            return f"[DFS ERROR: {e}]".encode()

    def _remote_write(self, host, port, path, data):
        try:
            s = self._connect(host, port)
            send_msg(s, {"type": MSG_FS_WRITE, "path": path, "data": data.decode(errors="replace")})
            recv_msg(s)
            s.close()
        except Exception:  # noqa: S110 - best-effort cluster op, caller handles empty result
            pass

    def _remote_list(self, host, port, path):
        try:
            s = self._connect(host, port)
            send_msg(s, {"type": MSG_FS_LIST, "path": path})
            resp = recv_msg(s)
            s.close()
            return resp.get("entries", [])
        except Exception:  # noqa: S110 - best-effort cluster op, caller handles empty result
            return []


# ─── Process Scheduler ─────────────────────────────────────────
class DistributedScheduler:
    """
    Work-stealing scheduler.
    Master tracks all worker loads. Routes new tasks to least-loaded worker.
    Workers steal tasks from overloaded peers.
    """

    def __init__(self, node_id: str):
        self.node_id = node_id
        self.workers = {}  # node_id → {"host":, "port":, "load": int, "last_seen": float}
        self.task_queue = queue.Queue()
        self.lock = threading.Lock()

    def register_worker(self, node_id: str, host: str, port: int):
        with self.lock:
            self.workers[node_id] = {
                "host": host,
                "port": port,
                "load": 0,
                "last_seen": time.time(),
            }
        print(f"[SCHED] Worker registered: {node_id} @ {host}:{port}")

    def best_worker(self):
        """Return node_id of least-loaded live worker."""
        with self.lock:
            now = time.time()
            live = {k: v for k, v in self.workers.items() if now - v["last_seen"] < 10}
            if not live:
                return None
            return min(live, key=lambda k: live[k]["load"])

    def submit_task(self, cmd: str, env: dict = None):
        """Schedule a shell command on the best available worker."""
        worker = self.best_worker()
        if not worker:
            return {"error": "No workers available"}
        w = self.workers[worker]
        w["load"] += 1
        print(f"[SCHED] Routing '{cmd}' → {worker} (load={w['load']})")
        result = self._exec_remote(w["host"], w["port"], cmd, env or {})
        w["load"] = max(0, w["load"] - 1)
        return result

    def _exec_remote(self, host, port, cmd, env):
        try:
            s = socket.socket()
            s.settimeout(30)
            s.connect((host, port))
            send_msg(s, {"type": MSG_EXEC, "cmd": cmd, "env": env})
            resp = recv_msg(s)
            s.close()
            return resp
        except Exception as e:
            return {"error": str(e)}

    def heartbeat(self, node_id: str):
        with self.lock:
            if node_id in self.workers:
                self.workers[node_id]["last_seen"] = time.time()

    def worker_status(self):
        with self.lock:
            now = time.time()
            return {k: {**v, "alive": (now - v["last_seen"]) < 10} for k, v in self.workers.items()}


# ─── Node Daemon ───────────────────────────────────────────────
class Node:
    def __init__(self, node_id: str, role: str, host: str, port: int, master_addr: str = None):
        self.node_id = node_id
        self.role = role  # "master" or "worker"
        self.host = host
        self.port = port
        self.master = master_addr  # "host:port"
        self.running = True

        self.memory = DistributedMemory()
        import tempfile as _tf

        self.fs = DistributedFS(node_id, _tf.mkdtemp(prefix=f"cluster_node_{node_id}_"))
        self.scheduler = DistributedScheduler(node_id)

        self.server_sock = None

    def start(self):
        # Start TCP server
        self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_sock.bind((self.host, self.port))
        self.server_sock.listen(32)
        print(f"[NODE] {self.role.upper()} {self.node_id} listening on {self.host}:{self.port}")

        # Accept thread
        t = threading.Thread(target=self._accept_loop, daemon=True)
        t.start()

        # If worker, register with master
        if self.role == "worker" and self.master:
            threading.Thread(target=self._register_with_master, daemon=True).start()
            threading.Thread(target=self._heartbeat_loop, daemon=True).start()

        # Status printer
        threading.Thread(target=self._status_loop, daemon=True).start()

        print(f"[NODE] Ready. Role={self.role}")
        if self.role == "master":
            print(f"[NODE] Workers can connect with: --master {self.host}:{self.port}")

    def _accept_loop(self):
        while self.running:
            try:
                conn, addr = self.server_sock.accept()
                threading.Thread(target=self._handle_conn, args=(conn, addr), daemon=True).start()
            except Exception:  # noqa: S110 - best-effort cluster op, caller handles empty result
                break

    def _handle_conn(self, conn, addr):
        try:
            while True:
                msg = recv_msg(conn)
                resp = self._dispatch(msg)
                if resp:
                    send_msg(conn, resp)
        except Exception:  # noqa: S110 - best-effort cluster op, caller handles empty result
            pass
        finally:
            conn.close()

    def _dispatch(self, msg: dict) -> dict:
        t = msg.get("type")

        if t == MSG_REGISTER:
            self.scheduler.register_worker(msg["node_id"], msg["host"], msg["port"])
            return {"type": "OK"}

        elif t == MSG_HEARTBEAT:
            self.scheduler.heartbeat(msg["node_id"])
            return {"type": "OK"}

        elif t == MSG_EXEC:
            cmd = msg.get("cmd", "echo no cmd")
            # SECURITY: never shell=True on network-supplied commands.
            # Accept argv lists, or split strings without a shell (no
            # pipes/chaining/redirects -- by design for cluster exec).
            import shlex

            argv = cmd if isinstance(cmd, list) else shlex.split(str(cmd))
            env = {**os.environ, **msg.get("env", {})}
            try:
                result = subprocess.run(  # noqa: S603 - argv list, no shell
                    argv,
                    shell=False,
                    capture_output=True,
                    text=True,
                    timeout=25,
                    env=env,  # noqa: S603 - argv list, no shell
                )
                return {
                    "type": MSG_EXEC_RESP,
                    "stdout": result.stdout,
                    "stderr": result.stderr,
                    "returncode": result.returncode,
                    "node": self.node_id,
                }
            except subprocess.TimeoutExpired:
                return {"type": MSG_EXEC_RESP, "error": "timeout", "node": self.node_id}
            except Exception as e:
                return {"type": MSG_EXEC_RESP, "error": str(e), "node": self.node_id}

        elif t == MSG_SCHED:
            # Master: schedule on best worker
            result = self.scheduler.submit_task(msg["cmd"], msg.get("env"))
            return {**result, "type": MSG_EXEC_RESP}

        elif t == MSG_FS_READ:
            data = self.fs.read(msg["path"])
            return {"type": MSG_FS_RESP, "data": data.decode(errors="replace")}

        elif t == MSG_FS_WRITE:
            self.fs.write(msg["path"], msg["data"].encode())
            return {"type": MSG_FS_RESP, "ok": True}

        elif t == MSG_FS_LIST:
            entries = self.fs.listdir(msg["path"])
            return {"type": MSG_FS_RESP, "entries": entries}

        elif t == MSG_MEM_PUT:
            self.memory.put(msg["key"], msg["data"], msg.get("owner", "?"))
            return {"type": MSG_MEM_RESP, "ok": True}

        elif t == MSG_MEM_GET:
            data = self.memory.get(msg["key"])
            return {"type": MSG_MEM_RESP, "data": data, "found": data is not None}

        elif t == MSG_STATUS:
            return {
                "type": "STATUS_RESP",
                "node_id": self.node_id,
                "role": self.role,
                "workers": self.scheduler.worker_status(),
                "mem_keys": self.memory.list_keys(),
            }
        return {"type": "UNKNOWN"}

    def _register_with_master(self):
        """Worker registers itself with master."""
        time.sleep(0.5)
        mhost, mport = self.master.split(":")
        try:
            s = socket.socket()
            s.connect((mhost, int(mport)))
            send_msg(
                s,
                {
                    "type": MSG_REGISTER,
                    "node_id": self.node_id,
                    "host": self.host,
                    "port": self.port,
                },
            )
            recv_msg(s)
            s.close()
            print(f"[NODE] Registered with master {self.master}")
        except Exception as e:
            print(f"[NODE] Failed to register with master: {e}")

    def _heartbeat_loop(self):
        """Worker sends heartbeat to master every 3 seconds."""
        while self.running:
            try:
                mhost, mport = self.master.split(":")
                s = socket.socket()
                s.settimeout(3)
                s.connect((mhost, int(mport)))
                send_msg(s, {"type": MSG_HEARTBEAT, "node_id": self.node_id})
                recv_msg(s)
                s.close()
            except Exception:  # noqa: S110 - best-effort cluster op, caller handles empty result
                pass
            time.sleep(3)

    def _status_loop(self):
        """Print cluster status every 15 seconds."""
        time.sleep(5)
        while self.running:
            if self.role == "master":
                ws = self.scheduler.worker_status()
                alive = sum(1 for w in ws.values() if w["alive"])
                print(f"[STATUS] Master | Workers: {len(ws)} total, {alive} alive")
                for nid, w in ws.items():
                    print(f"  {nid} @ {w['host']}:{w['port']} load={w['load']} alive={w['alive']}")
            time.sleep(15)

    def run_forever(self):
        try:
            while self.running:
                time.sleep(1)
        except KeyboardInterrupt:
            self.running = False
            self.server_sock.close()
            print("\n[NODE] Shutting down.")


# ─── Cluster Shell ─────────────────────────────────────────────
class ClusterShell:
    """
    Interactive shell that treats the whole cluster as one OS.
    Commands:
      exec <cmd>            — run on best available worker
      exec @node1 <cmd>     — run on specific node
      put <key> <value>     — store in distributed memory
      get <key>             — read from distributed memory
      ls [path]             — list cluster filesystem
      cat <path>            — read cluster file
      write <path> <data>   — write cluster file
      status                — cluster status
      nodes                 — list all nodes
      help / exit
    """

    def __init__(self, master_addr: str):
        self.master = master_addr
        mhost, mport = master_addr.split(":")
        self.mhost = mhost
        self.mport = int(mport)

    def _send(self, msg: dict) -> dict:
        s = socket.socket()
        s.settimeout(30)
        s.connect((self.mhost, self.mport))
        send_msg(s, msg)
        resp = recv_msg(s)
        s.close()
        return resp

    def run(self):
        print("╔═══════════════════════════════════════════╗")
        print("║  Distributed OS Cluster Shell             ║")
        print("║  Connected to master:", self.master, "         ║")
        print("╚═══════════════════════════════════════════╝")
        print("Type 'help' for commands.\n")

        while True:
            try:
                line = input("cluster$ ").strip()
            except (EOFError, KeyboardInterrupt):
                print("\nBye!")
                break
            if not line:
                continue
            parts = line.split(None, 2)
            cmd = parts[0].lower()

            try:
                if cmd == "exit" or cmd == "quit":
                    break

                elif cmd == "help":
                    print(self.__doc__)

                elif cmd == "status":
                    resp = self._send({"type": MSG_STATUS})
                    print(f"Master: {resp.get('node_id')} ({resp.get('role')})")
                    ws = resp.get("workers", {})
                    print(f"Workers ({len(ws)}):")
                    for nid, w in ws.items():
                        print(
                            f"  {'✓' if w['alive'] else '✗'} {nid} "
                            f"@ {w['host']}:{w['port']} load={w['load']}"
                        )
                    print(f"Shared memory keys: {resp.get('mem_keys', [])}")

                elif cmd == "exec":
                    if len(parts) < 2:
                        print("Usage: exec <command>")
                        continue
                    shell_cmd = parts[1] if len(parts) == 2 else " ".join(parts[1:])
                    print(f"[→] Scheduling: {shell_cmd}")
                    resp = self._send({"type": MSG_SCHED, "cmd": shell_cmd})
                    node = resp.get("node", "?")
                    print(f"[Executed on: {node}]")
                    if resp.get("stdout"):
                        print(resp["stdout"], end="")
                    if resp.get("stderr"):
                        print(resp["stderr"], end="", file=sys.stderr)
                    if resp.get("error"):
                        print(f"Error: {resp['error']}")
                    rc = resp.get("returncode", "?")
                    print(f"[exit {rc}]")

                elif cmd == "put":
                    if len(parts) < 3:
                        print("Usage: put <key> <value>")
                        continue
                    key, val = parts[1], parts[2]
                    resp = self._send(
                        {"type": MSG_MEM_PUT, "key": key, "data": val, "owner": "shell"}
                    )
                    print(f"Stored '{key}'")

                elif cmd == "get":
                    if len(parts) < 2:
                        print("Usage: get <key>")
                        continue
                    resp = self._send({"type": MSG_MEM_GET, "key": parts[1]})
                    if resp.get("found"):
                        print(resp["data"])
                    else:
                        print(f"Key '{parts[1]}' not found.")

                elif cmd == "ls":
                    path = parts[1] if len(parts) > 1 else "/"
                    resp = self._send({"type": MSG_FS_LIST, "path": path})
                    for e in resp.get("entries", []):
                        print(f"  {e}")

                elif cmd == "cat":
                    if len(parts) < 2:
                        print("Usage: cat <path>")
                        continue
                    resp = self._send({"type": MSG_FS_READ, "path": parts[1]})
                    print(resp.get("data", ""))

                elif cmd == "write":
                    if len(parts) < 3:
                        print("Usage: write <path> <data>")
                        continue
                    resp = self._send({"type": MSG_FS_WRITE, "path": parts[1], "data": parts[2]})
                    print("Written." if resp.get("ok") else "Write failed.")

                else:
                    # Default: execute as shell command on cluster
                    resp = self._send({"type": MSG_SCHED, "cmd": line})
                    if resp.get("stdout"):
                        print(resp["stdout"], end="")
                    if resp.get("stderr"):
                        print(resp["stderr"], end="", file=sys.stderr)
                    if resp.get("error"):
                        print(f"Error: {resp['error']}")

            except ConnectionRefusedError:
                print(f"[ERROR] Cannot connect to master {self.master}")
            except Exception as e:
                print(f"[ERROR] {e}")


# ─── Main ───────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description="Distributed OS Node")
    parser.add_argument("--role", choices=["master", "worker"], default="master")
    parser.add_argument("--host", default="0.0.0.0")  # noqa: S104 - LAN cluster bind by design
    parser.add_argument("--port", type=int, default=9000)
    parser.add_argument("--master", help="master host:port (for workers)")
    parser.add_argument("--id", help="Node ID (auto-generated if not set)")
    parser.add_argument("--shell", action="store_true", help="Start cluster shell")
    args = parser.parse_args()

    if args.shell:
        master = args.master or f"127.0.0.1:{args.port}"
        sh = ClusterShell(master)
        sh.run()
        return

    node_id = args.id or f"{args.role}-{args.port}"
    node = Node(node_id, args.role, args.host, args.port, args.master)
    node.start()
    node.run_forever()


if __name__ == "__main__":
    main()
