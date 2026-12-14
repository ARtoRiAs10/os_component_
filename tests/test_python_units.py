"""Unit tests for the Python projects (imported as modules, no servers started)."""

import importlib.util
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load(name, relpath):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, relpath))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_unikernel_audit_syscalls():
    mod = _load("unikernel_builder", "os_projects/12_unikernel_compiler/src/unikernel_builder.py")
    # audit_syscalls maps libc calls -> required driver categories.
    found = mod.audit_syscalls('#include <unistd.h>\nvoid f(){ write(1, "x", 1); read(0, b, 1); }')
    assert found == {"console"}
    assert mod.audit_syscalls("socket(1,2,3);") == {
        "net",
        "console",
    } or "net" in mod.audit_syscalls("socket(1,2,3);")


def test_unikernel_generate_c_contains_entry():
    mod = _load("unikernel_builder2", "os_projects/12_unikernel_compiler/src/unikernel_builder.py")
    c = mod.generate_unikernel_c("int main(void){return 42;}", drivers=set())
    assert "main" in c


def test_distributed_memory_put_get():
    mod = _load("dist_node", "os_projects/13_distributed_os/src/node.py")
    mem = mod.DistributedMemory()
    mem.put("key1", "value1", "node-1")
    assert mem.get("key1") == "value1"
    assert mem.get("missing") is None
    assert mem.list_keys() == ["key1"]
