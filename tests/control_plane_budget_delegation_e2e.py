#!/usr/bin/env python3
"""End-to-end control-plane budget conservation, delegation narrowing, and audit-chain integrity test."""
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile

from listener_reload import free_port, wait_for


def main():
    binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else "build/kfik").resolve())
    with tempfile.TemporaryDirectory(prefix="kgw-cp-bd-") as tmp:
        root = Path(tmp)
        port = free_port(socket.SOCK_STREAM)
        cfg = root / "control.json"
        cfg.write_text(json.dumps({
            "bind": "127.0.0.1",
            "port": port,
            "state_db": str(root / "state.sqlite"),
            "admin_token_env": "CP_ADMIN",
            "audit_token_env": "CP_AUDIT",
            "maas_usage_token_env": "CP_USAGE",
        }))
        env = dict(os.environ, CP_ADMIN="adm-tok", CP_AUDIT="aud-tok", CP_USAGE="use-tok")

        def call(path, expect_status=200, data=None, role="admin"):
            c = HTTPConnection("127.0.0.1", port, timeout=3)
            headers = {"Connection": "close", "Content-Type": "application/json"}
            if role == "admin":
                headers["Authorization"] = "Bearer adm-tok"
            elif role == "audit":
                headers["Authorization"] = "Bearer aud-tok"
            body = json.dumps(data) if isinstance(data, dict) else data
            try:
                c.request("GET" if data is None else "POST", path, body, headers)
                resp = c.getresponse()
                payload = json.loads(resp.read())
                assert resp.status == expect_status, (path, expect_status, resp.status, payload)
                return payload
            finally:
                c.close()

        proc = subprocess.Popen([binary, "control", "--config", str(cfg)], cwd=root, env=env)
        try:
            wait_for(lambda: call("/healthz", role=None)["status"] == "ok", "control plane not ready")

            # 1. Multi-tier budget conservation (tenant=5, project=3 -> effective ceiling is 3)
            call("/v1/budgets", 200, {"tier": "tenant", "scope": "t1", "operation": "infer", "limit_requests": 5})
            call("/v1/budgets", 200, {"tier": "project", "scope": "p1", "operation": "infer", "limit_requests": 3})
            lease = {"tenant": "t1", "project": "p1", "env": "prod", "operation": "infer"}
            assert call("/v1/budgets/reserve", 200, dict(lease, units=2))["lease_id"]
            # Requesting 2 more exceeds project limit (2 + 2 > 3) -> denied without mutating balance
            call("/v1/budgets/reserve", 409, dict(lease, units=2))
            # Exact remaining 1 unit succeeds (2 + 1 == 3)
            assert call("/v1/budgets/reserve", 200, dict(lease, units=1))["lease_id"]
            # Any further unit is denied (3 + 1 > 3)
            call("/v1/budgets/reserve", 409, dict(lease, units=1))

            # 2. Delegation depth & TTL boundary enforcement (1..=3 depth, 1..=900s TTL)
            base_del = {
                "subject": "agent-root", "delegate": "agent-mid", "tenant": "t1",
                "operation": "infer", "resource": "urn:plat:model:alpha",
            }
            call("/v1/delegations", 422, dict(base_del, ttl_sec=0, depth=1))
            call("/v1/delegations", 422, dict(base_del, ttl_sec=901, depth=1))
            call("/v1/delegations", 422, dict(base_del, ttl_sec=120, depth=0))
            call("/v1/delegations", 422, dict(base_del, ttl_sec=120, depth=4))

            parent = call("/v1/delegations", 201, dict(base_del, ttl_sec=300, depth=2))["ticket"]
            assert call("/v1/delegations/verify", 200, {"ticket": parent, "operation": "infer", "resource": "urn:plat:model:alpha"})["valid"]

            # Narrowing exchange succeeds with shorter TTL; cannot exceed parent scope
            child = call("/v1/delegations/exchange", 200, {"ticket": parent, "delegate": "agent-leaf", "ttl_sec": 60})["ticket"]
            assert call("/v1/delegations/verify", 200, {"ticket": child, "operation": "infer", "resource": "urn:plat:model:alpha"})["valid"]
            call("/v1/delegations/verify", 401, {"ticket": child, "operation": "admin", "resource": "urn:plat:model:alpha"})

            # 3. Key revocation & audit hash-chain integrity
            k = call("/v1/keys", 201, {"tenant": "t1", "project": "p1", "env": "prod", "org": "org1"})
            assert call(f"/v1/keys/{k['id']}/revoke", 200, {})["revoked"]
            revs = call("/v1/revocations", 200)
            assert k["id"] in json.dumps(revs)
            assert call("/v1/audit/verify", 200, role="audit")["valid"]
            print("PASS: control_plane_budget_delegation_e2e")
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    main()
