"""BDD steps for tests/os_components.feature."""

import subprocess

import pytest
from pytest_bdd import given, scenario, then, when


@pytest.fixture
def ctx():
    return {}


@scenario("os_components.feature", "Disk scheduler demo runs all algorithms")
def test_bdd_scheduler():
    pass


@scenario("os_components.feature", "KV store demo writes and reads back")
def test_bdd_kv():
    pass


@scenario("os_components.feature", "WASM runtime executes the built-in module")
def test_bdd_wasm():
    pass


@given("the disk scheduler is built")
def _sched(ctx, built):
    ctx["bin"] = built["04_disk_scheduler"]


@given("the KV storage engine is built")
def _kv(ctx, built):
    ctx["bin"] = built["05_kv_storage_engine"]


@given("the WASM runtime is built")
def _wasm(ctx, built):
    ctx["bin"] = built["11_wasm_runtime"]


@when("I run it")
def _run(ctx):
    ctx["proc"] = subprocess.run([ctx["bin"]], capture_output=True, text=True, timeout=60)


@when("I run it in a scratch directory")
def _run_tmp(ctx, tmp_path):
    ctx["proc"] = subprocess.run(
        [ctx["bin"]], cwd=str(tmp_path), capture_output=True, text=True, timeout=60
    )
    ctx["tmp"] = tmp_path


@when("I run it without a file argument")
def _run_noargs(ctx):
    ctx["proc"] = subprocess.run([ctx["bin"]], capture_output=True, text=True, timeout=60)


@then("it prints a scheduler banner and completes")
def _sched_out(ctx):
    assert ctx["proc"].returncode == 0
    assert "Disk I/O Scheduler" in ctx["proc"].stdout


@then("it reports a PUT and creates its data directory")
def _kv_out(ctx):
    assert "[PUT]" in ctx["proc"].stdout
    assert (ctx["tmp"] / "kvdb").is_dir()


@then("the built-in hello module executes successfully")
def _wasm_out(ctx):
    assert ctx["proc"].returncode == 0
    assert "Hello" in ctx["proc"].stdout
