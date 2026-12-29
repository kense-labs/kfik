K ?= k

.PHONY: formal verify-native emit-bmc cbmc-verify bce-report bce-test release-hygiene workflow-gates gateway-yaml-schema all build build-release build-native check test e2e e2e-native site bench clean

all: build

formal: verify-gateway-workers
	python3 verification/prove.py
	python3 -B verification/mutations.py

release-hygiene:
	python3 -B scripts/check-release-hygiene.py

workflow-gates:
	bash scripts/check-workflows.sh

gateway-yaml-schema:
	bash scripts/check-migration-gateway-yaml.sh

verify-native:
	$(K) verify --cross-check --stats --timeout 15000 --check-freeze verification/kfik.verify.lock --verify-cert verification/kfik.cert.json domain/verified_kernel.k
	$(K) claims --json domain/verified_kernel.k >/dev/null

emit-bmc:
	$(K) verify --emit-bmc verification/kfik_bmc.c domain/verified_kernel.k
	cc -std=c11 -fsyntax-only verification/kfik_bmc.c

cbmc-verify: emit-bmc
	cbmc --signed-overflow-check --bounds-check --pointer-check --div-by-zero-check --unwind 17 --unwinding-assertions verification/kfik_bmc.c

bce-report:
	@mkdir -p build
	$(K) build cmd/main.k -O3 --stats --bce-lines -o build/kfik

bce-test:
	@mkdir -p build
	$(K) build cmd/main.k -O3 --lto --bce-test -o build/kfik

build:
	@mkdir -p build
	$(K) build cmd/main.k -o build/kfik

# Portable release build with -O3 --lto (safe across Linux CPUs of the same architecture).
build-release:
	@mkdir -p build
	$(K) build cmd/main.k -O3 --lto -o build/kfik

# Tune only for a compatible Linux CPU. Keep the portable artifact intact.
build-native:
	@mkdir -p build
	$(K) build cmd/main.k -O3 --lto --cpu=native -o build/kfik-native

check:
	$(K) check cmd/main.k

.PHONY: check-pod
check-pod:
	$(K) lock --offline --locked
	@mkdir -p build
	cd cmd/pod && $(K) build main.k --offline --locked -o ../../build/kfik-pod
	cd cmd/pod && $(K) test src/domain --build --offline --locked --require-tests
	cd cmd/pod && $(K) build response_check.k --offline --locked -o ../../build/response-check
	./build/response-check

test: build check-pod
	python3 -B tests/compare_results_test.py
	python3 -B tests/enterprise_ga_status_test.py
	python3 -B scripts/check-enterprise-ga-status.py
	@mkdir -p build
	$(K) build tests/crypto_sqlite_test.k -o build/crypto_sqlite_test
	$(K) build tests/domain_test.k -o build/domain_test
	$(K) build tests/gateway_test.k -o build/gateway_test
	$(K) build tests/control_plane_test.k -o build/control_plane_test
	$(K) build tests/h2_test.k -o build/h2_test
	$(K) build tests/h3_test.k -o build/h3_test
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
	$(K) build tests/gateway_api_test.k -o build/gateway_api_test
	$(K) build tests/migration_test.k -o build/migration_test
	$(K) build tests/traefik_migration_test.k -o build/traefik_migration_test
	$(K) build tests/inference_sched_test.k -o build/inference_sched_test
	./build/crypto_sqlite_test
	./build/domain_test
	./build/gateway_test
	./build/control_plane_test
	./build/h2_test
	./build/h3_test
	./build/fault_injection_test
	@limit=$$(ulimit -Sn); if [ "$$limit" != unlimited ] && [ "$$limit" -lt 512 ]; then ulimit -Sn 512 || exit 1; fi; ./build/features_test
	./build/enterprise_test
	./build/protocol_perf_test
	./build/scaling_udp_test
	./build/advanced_parity_test
	./build/distributed_sni_test
	./build/platform_routing_test
	./build/edge_resilience_test
	./build/providers_test
	./build/gateway_api_test
	./build/migration_test
	./build/traefik_migration_test
	./build/inference_sched_test

.PHONY: protocol-drain
protocol-drain: E2E_BIN ?= build/kfik
protocol-drain:
	python3 -B tests/protocol_drain.py $(E2E_BIN)
	python3 -B tests/http3_drain.py $(E2E_BIN)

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
	python3 tests/health_probe_timeout.py $(E2E_BIN)
	python3 tests/tunnel_flow.py $(E2E_BIN)
	python3 tests/http1_active_connections.py $(E2E_BIN)
	python3 tests/h2_idle_connections.py $(E2E_BIN)
	python3 tests/h2_active_connections.py $(E2E_BIN)
	python3 tests/high_concurrency_capacity.py $(E2E_BIN)
	python3 tests/multi_conn_direct_grpc.py $(E2E_BIN)
	python3 tests/compiled_router_and_smuggling.py $(E2E_BIN)
	python3 tests/tls_sni_passthrough_e2e.py $(E2E_BIN)
	python3 tests/h2_coalesced_and_flow_e2e.py $(E2E_BIN)
	python3 tests/resilience_and_ratelimit_e2e.py $(E2E_BIN)
	python3 tests/control_plane_budget_delegation_e2e.py $(E2E_BIN)
	python3 tests/h2_protocol_abuse_and_goaway_e2e.py $(E2E_BIN)
	python3 tests/websocket_fragment_and_ping_e2e.py $(E2E_BIN)
	python3 tests/openai_sse_metering_and_kv_e2e.py $(E2E_BIN)
	python3 tests/sighup_live_multiplex_reload_e2e.py $(E2E_BIN)
	python3 tests/http1_security_limits_e2e.py $(E2E_BIN)
	python3 tests/http3_quic_e2e.py $(E2E_BIN)
	python3 tests/http3_managed_e2e.py $(E2E_BIN)
	$(MAKE) protocol-drain E2E_BIN=$(E2E_BIN)
	bash tests/e2e_parity.sh

site:
	python3 docs/diagrams/generate_diagrams.py
	python3 website/scripts/check_site.py

bench: build
	bash tests/bench.sh

clean:
	rm -rf build

.PHONY: verify-gateway-workers
verify-gateway-workers:
	python3 -B verification/gateway_workers.py
