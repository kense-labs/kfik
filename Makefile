K ?= $(or $(wildcard $(abspath .tools/klang-0.6.0/build/k)),$(wildcard $(abspath ../klang/build/k)),k)

.PHONY: formal all build build-release build-native build-wire check test e2e e2e-native bench clean

all: build

formal:
	python3 verification/prove.py
	python3 -B verification/mutations.py

build:
	@mkdir -p build
	$(K) build cmd/main.k -o build/kfik

# Portable release build with -O3 (safe across Linux CPUs of the same architecture).
build-release:
	@mkdir -p build
	$(K) build cmd/main.k -O3 -o build/kfik

# Tune only for a compatible Linux CPU. Keep the portable artifact intact.
build-native:
	@mkdir -p build
	$(K) build cmd/main.k -O3 --lto --cpu=native -o build/kfik-native

build-wire:
	bash scripts/build-wire.sh "$(K)" build/kfik-wire

check:
	$(K) check cmd/main.k

test: build
	python3 -B tests/compare_results_test.py
	python3 -B tests/enterprise_ga_status_test.py
	python3 -B scripts/check-enterprise-ga-status.py
	@mkdir -p build
	$(K) build tests/crypto_sqlite_test.k -o build/crypto_sqlite_test
	$(K) build tests/domain_test.k -o build/domain_test
	$(K) build tests/gateway_test.k -o build/gateway_test
	$(K) build tests/control_plane_test.k -o build/control_plane_test
	$(K) build tests/h2_test.k -o build/h2_test
	$(K) build tests/fault_injection_test.k -o build/fault_injection_test
	$(K) build tests/features_test.k -o build/features_test
	$(K) build tests/enterprise_test.k -o build/enterprise_test
	$(K) build tests/protocol_perf_test.k -o build/protocol_perf_test
	$(K) build tests/scaling_udp_test.k -o build/scaling_udp_test
	$(K) build tests/advanced_parity_test.k -o build/advanced_parity_test
	$(K) build tests/distributed_sni_test.k -o build/distributed_sni_test
	$(K) build tests/platform_routing_test.k -o build/platform_routing_test
	$(K) build tests/edge_resilience_test.k -o build/edge_resilience_test
	$(K) build tests/providers_test.k -o build/providers_test
	$(K) build tests/inference_sched_test.k -o build/inference_sched_test
	./build/crypto_sqlite_test
	./build/domain_test
	./build/gateway_test
	./build/control_plane_test
	./build/h2_test
	./build/fault_injection_test
	./build/features_test
	./build/enterprise_test
	./build/protocol_perf_test
	./build/scaling_udp_test
	./build/advanced_parity_test
	./build/distributed_sni_test
	./build/platform_routing_test
	./build/edge_resilience_test
	./build/providers_test
	./build/inference_sched_test

e2e: E2E_BIN := build/kfik
e2e: export KFIK_BINARY := $(CURDIR)/build/kfik
e2e: build
e2e-native: E2E_BIN := build/kfik-native
e2e-native: export KFIK_BINARY := $(CURDIR)/build/kfik-native
e2e-native: build-native
e2e e2e-native:
	python3 tests/config_validation.py $(E2E_BIN)
	python3 tests/compression_contract.py $(E2E_BIN)
	python3 tests/cli_contract.py $(E2E_BIN)
	python3 tests/control_contract.py $(E2E_BIN)
	python3 tests/policy_sync.py $(E2E_BIN)
	python3 tests/state_contract.py $(E2E_BIN)
	python3 tests/grpc_bridge.py $(E2E_BIN)
	python3 tests/grpc_reuse.py $(E2E_BIN)
	python3 tests/static_contract.py $(E2E_BIN)
	python3 tests/docker_unix_contract.py $(E2E_BIN)
	python3 tests/provider_listeners.py $(E2E_BIN)
	python3 tests/json_config_e2e.py $(E2E_BIN)
	python3 tests/witness_shutdown.py $(E2E_BIN)
	python3 tests/self_update.py $(E2E_BIN)
	python3 tests/edge_idle_connections.py $(E2E_BIN)
	python3 tests/http1_edge_readiness.py $(E2E_BIN)
	python3 tests/http1_edge_readiness.py $(E2E_BIN) --tls
	python3 tests/tunnel_flow.py $(E2E_BIN)
	python3 tests/http1_active_connections.py $(E2E_BIN)
	python3 tests/h2_idle_connections.py $(E2E_BIN)
	python3 tests/h2_active_connections.py $(E2E_BIN)
	bash tests/e2e_parity.sh

bench: build
	bash tests/bench.sh

clean:
	rm -rf build
