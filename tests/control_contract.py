#!/usr/bin/env python3
"""Black-box standalone control API tests with an isolated SQLite database."""
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

from listener_reload import free_port, wait_for


def exercise(binary, temp):
    port = free_port(socket.SOCK_STREAM)
    config = temp / "control.json"
    config.write_text(json.dumps({
        "bind": "127.0.0.1", "port": port, "state_db": str(temp / "state.sqlite"),
        "admin_token_env": "TEST_ADMIN", "audit_token_env": "TEST_AUDIT",
        "maas_usage_token_env": "TEST_USAGE",
    }))
    env = dict(os.environ, TEST_ADMIN="local-admin", TEST_AUDIT="local-audit",
               TEST_USAGE="local-usage")
    checks = 0

    def call(path, status=200, data=None, role="admin"):
        nonlocal checks
        client = HTTPConnection("127.0.0.1", port, timeout=3)
        headers = {"Connection": "close", "Content-Type": "application/json"}
        if role:
            headers["Authorization"] = "Bearer local-" + role
        body = json.dumps(data) if isinstance(data, dict) else data
        try:
            client.request("GET" if data is None else "POST", path, body, headers)
            response = client.getresponse()
            payload = json.loads(response.read())
            assert response.status == status, (path, status, response.status, payload)
            if status >= 400:
                expected = {400: "invalid_request", 401: "unauthorized", 404: "not_found",
                            409: "conflict", 422: "contract_violation"}
                assert payload["error"]["code"] == expected[status], (path, payload)
            checks += 1
            return payload
        finally:
            client.close()

    original = config.read_text()
    invalid = temp / "invalid.sqlite"
    invalid.write_bytes(b"malformed database")
    invalid.chmod(0o600)
    public = temp / "public.sqlite"
    public.touch(mode=0o600)
    public.chmod(0o644)
    link = temp / "linked.sqlite"
    link.symlink_to(invalid)
    for state in (invalid, public, link, temp, temp / "absent" / "db", temp / ("x" * 300)):
        config.write_text(json.dumps(dict(json.loads(original), state_db=str(state))))
        result = subprocess.run([binary, "control", "--config", config], cwd=temp, env=env,
                                text=True, capture_output=True, timeout=6)
        assert result.returncode == 1 and "failed opening state_db" in result.stderr, (state, result)
        assert invalid.read_bytes() == b"malformed database" and public.stat().st_size == 0
    print("PASS SQLite rejects malformed, public, linked, directory, missing-parent and overlong paths")
    config.write_text(original)
    for iteration in range(2):
        child = subprocess.Popen([binary, "control", "--config", config], cwd=temp, env=env)
        try:
            wait_for(lambda: call("/healthz", role=None)["status"] == "ok", "control not ready")
            if iteration:
                assert "batch_0123456789abcdef01234567" in json.dumps(call("/v1/batches/reports/batch_0123456789abcdef01234567"))
                assert "tenant-test" in json.dumps(call("/v1/budgets"))
                assert call("/v1/audit/verify", role="audit")["valid"]
                break
            call("/readyz", role=None)
            for role in (None, "audit", "usage"):
                call("/v1/budgets", 401, role=role)
            call("/v1/audit/events", 401, role="usage")
            call("/v1/usage", 401, role="audit")
            for route in ("keys", "budgets", "budgets/reserve", "vault/providers",
                          "api/__local/vault/redeem", "batches/reports", "delegations",
                          "delegations/exchange", "delegations/verify"):
                call("/v1/" + route, 400, "{")
                call("/v1/" + route, 422, {})
            for route in ("keys", "revocations", "budgets", "vault/providers",
                          "maas/releases", "batches/reports"):
                call("/v1/" + route)
            for route in ("keys", "maas/releases", "batches/reports"):
                call("/v1/" + route + "/absent", 404)
            call("/v1/keys/absent/revoke", 404, {})
            key = call("/v1/keys", 201, dict(tenant="tenant-test", project="demo",
                                             env="local", org="example"))
            key_path = "/v1/keys/" + key["id"]
            assert key["token"] and key["token"] not in json.dumps(call(key_path))
            assert call(key_path + "/revoke", data={})["revoked"]
            call(key_path + "/revoke", 404, {})
            assert key["id"] in json.dumps(call("/v1/revocations"))
            providers = "/v1/vault/providers"
            provider = providers + "/test-provider"
            call(provider + "/rotate", 404, {})
            call(provider + "/revoke", 404, {})
            call(providers, 201, dict(provider_id="test-provider", tenant="tenant-test",
                 provider_url="https://vault.invalid:8200", secret_ref="urn:plat:vault:secret:test",
                 kms_key_id="transit/test"))
            call(provider + "/rotate", 422, {})
            rotated = {"secret_ref": "urn:plat:vault:secret:rotated"}
            assert rotated["secret_ref"] in json.dumps(call(provider + "/rotate", data=rotated))
            call(provider + "/revoke", data={})
            call(provider + "/rotate", 409, rotated)
            # Only writes model metadata inside the disposable local SQLite database.
            releases = "/v1/maas/releases"
            model = releases + "/model-a"
            first, second = ("sha256:" + ch * 64 for ch in "ab")
            call(releases, 422, {})
            call(model + "/rollback", 404, {})
            call(model + "/override", 404, {})
            call(releases, data=dict(model_alias="model-a", deployment_id=10, digest=first))
            call(model + "/rollback", 409, {})
            call(releases, data=dict(model_alias="model-a", deployment_id=11, digest=second))
            assert call(model)["digest"] == second
            call(model + "/override", 422, {})
            call(model + "/override", data=dict(tenant="tenant-test", digest=first))
            call(releases + "/readiness")
            assert call(model + "/rollback", data={})["digest"] == first
            call("/v1/budgets", data={"tier": "tenant", "scope": "tenant-test",
                                       "operation": "probe", "limit_requests": 2})
            lease = dict(tenant="tenant-test", project="demo", env="local", operation="probe")
            assert call("/v1/budgets/reserve", data=dict(lease, units=1))["lease_id"]
            call("/v1/budgets/reserve", 409, dict(lease, units=2))
            assert call("/v1/budgets/reserve", data=dict(lease, units=1))["lease_id"]
            call("/v1/budgets/reserve", 409, lease)
            endpoint = "/v1/batches/reports"
            call(endpoint, 201, dict(batch_id="batch_0123456789abcdef01234567", tenant="tenant-test", total_requests=3))
            single = endpoint + "/batch_0123456789abcdef01234567"
            assert "batch_0123456789abcdef01234567" in json.dumps(call(single))
            reconcile = single + "/reconcile"
            call(reconcile, 422, {})
            outcome = dict(completed_requests=2, failed_requests=1, status="completed")
            call(reconcile, 422, dict(outcome, status="unknown"))
            call(reconcile, data=dict(completed_requests=1, failed_requests=0, status="running"))
            call(reconcile, 409, dict(completed_requests=0, failed_requests=0, status="running"))
            call(reconcile, data=outcome)
            call(reconcile, 409, outcome)
            assert call(single)["completed_requests"] == 2
            ticket = call("/v1/delegations", 201, dict(subject="origin", delegate="replica",
                          tenant="tenant-test", operation="probe", resource="urn:test:echo",
                          ttl_sec=120, depth=1))["ticket"]
            verify = "/v1/delegations/verify"
            assert call(verify, data={"ticket": ticket, "operation": "probe"})["valid"]
            call(verify, 401, {"ticket": ticket, "operation": "different"})
            call(verify, 401, {"ticket": ticket, "resource": "urn:test:other"})
            derived = call("/v1/delegations/exchange", data={
                "ticket": ticket, "delegate": "worker", "ttl_sec": 60})["ticket"]
            assert call(verify, data={"ticket": derived})["valid"]
            call("/v1/audit/events", role="audit")
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
                raise
    print(f"PASS {checks} control API checks including quota, batch, delegation and restart")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        exercise(Path(sys.argv[1]).resolve(), Path(tmp))
