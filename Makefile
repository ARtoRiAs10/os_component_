.PHONY: build test lint smoke clean

build: ## Build all userspace C projects (-Werror)
	bash os_projects/build_all.sh

test: ## pytest smoke/unit/BDD suite (builds C projects first via fixtures)
	python3 -m pytest tests/ -q

lint:
	ruff check tests benchmarks os_projects/12_unikernel_compiler/src os_projects/13_distributed_os/src os_projects/03_ebpf_firewall/src

clean:
	for d in os_projects/*/; do make -C $$d clean >/dev/null 2>&1 || true; done
SKIP := 1
