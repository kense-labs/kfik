"""Live managed policy rejection and quota checks with the paired OpenAI SDK fixture."""
import asyncio
from contextlib import asynccontextmanager
import hashlib
from uuid import UUID
import os
from pathlib import Path
import sys

import httpx
from managed_snapshot_e2e import envelope

repo = Path(os.environ.get("RUST_REPO", Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(repo / "tests/openai_sdk"))
from harness import GatewayHarness, TEST_API_KEY, TEST_ADMIN_TOKEN, GATEWAY_ID, MODEL_ID, CREDENTIAL_ID, TARGET_ID


class Gateway(GatewayHarness):
    def __init__(self, patch):
        super().__init__()
        self.patch = patch

    def _snapshot_acl(self, expiry):
        self.applied = self.patch(super()._snapshot_acl(expiry))
        return self.applied


@asynccontextmanager
async def live(patch=lambda text: text):
    gateway = Gateway(patch)
    try:
        await gateway.start()
        async with httpx.AsyncClient(base_url=gateway.base_url, trust_env=False,
                                     headers={"Authorization": "Bearer " + TEST_API_KEY}) as client:
            yield gateway, client
    finally:
        await gateway.close()


def denied(response, status, code):
    assert response.status_code == status, (response.status_code, response.text[:180])
    assert response.json()["error"]["code"] == code, response.text[:180]
    if status == 429:
        assert int(response.headers["Retry-After"]) > 0


async def boundaries():
    async with live() as (gateway, client):
        for value in ("", "Basic abc", "Bearer a3s_inf_bad!", "Bearer " + TEST_API_KEY[:-1] + "x"):
            response = await client.get("models", headers={"Authorization": value})
            denied(response, 401, "invalid_api_key")
            assert response.headers["WWW-Authenticate"] == 'Bearer realm="a3s-inference"'
        for method, path in (("GET", "completions"), ("POST", "models"), ("POST", "other")):
            denied(await client.request(method, path), 404, "not_found")
        for body in (b"{", b"{}", b'{"model":4}', b"[]",
                     b'{"model":"' + b'a'*256 + b'"}',
                     b'{"model":"sdk-model","prompt_cache_key":"' + b'a'*257 + b'"}'):
            denied(await client.post("chat/completions", content=body), 400, "invalid_request")
        denied(await client.post("completions", json={"model": "other", "prompt": "missing"}), 404, "not_found")
        assert not gateway.backend._scenarios
        response = await client.get("models")
        assert [entry["id"] for entry in response.json()["data"]] == ["sdk-model"]
    print("PASS inference authentication, method, endpoint, model and request validation")


async def policies():
    async with live() as (gateway, client):
        url = gateway._management_url
        token = {"Authorization": "Bearer " + TEST_ADMIN_TOKEN}
        initial = (await client.get(url("/snapshots/status"), headers=token)).json()["applied"]
        text = gateway.applied
        target = text[text.index('      targets "'):text.index("    grants")].split("    }\n\n")[0]
        model = text[text.index('    models "'):text.index("    grants")]
        grant = text[text.index('    grants "'):text.rindex("  }\n}")]
        cases = [
            ('router = "inference"', 'router = "missing"', 422),
            ('service = "model-service"', 'service = "missing"', 422),
            ('priority = 0', 'priority = 1', 422),
            ('internal-conformance-model', ' leading-space', 422),
            ('credential_generation = 1', 'credential_generation = 2', 422),
            ('request_burst = 16', 'request_burst = 121', 422),
            ('models = ["sdk-model"]', 'models = ["missing"]', 422),
            ('tokens_per_minute = 100000', 'tokens_per_minute = 0', 422),
            ('revoked = false', 'revoked = "unknown"', 422),
            ('endpoints = ["models",', 'endpoints = ["unknown",', 422),
            ('policy_revision = 1', 'policy_revision = 0', 422),
            (model, model + model, 422), (grant, grant + grant, 422), (target, target + target, 422),
        ]
        for old, replacement, status in cases:
            assert text.count(old) == 1
            patch = envelope(GATEWAY_ID, 2, 1, text.replace(old, replacement))
            patch["schema"] = "a3s.gateway.managed-snapshot.v1"
            reply = await client.post(url("/snapshots/apply"), json=patch, headers=token)
            assert reply.status_code == status, (old[:35], reply.status_code, reply.text[:160])
            current = (await client.get(url("/snapshots/status"), headers=token)).json()
            assert current["applied"] == initial
            assert (await client.get("models")).status_code == 200
    print(f"PASS {len(cases)} rejected inference snapshots preserve active revision and catalog")


async def budgets():
    def limited(text):
        return text.replace("tokens_per_minute = 100000", "tokens_per_minute = 32").replace(
            '"completions", "embeddings"', '"completions"')
    async with live(limited) as (gateway, client):
        denied(await client.post("embeddings", json=dict(model="sdk-model", input="abc")), 404, "not_found")
        for value in (33, 2**63, 2**64 - 1):
            body = dict(model="sdk-model", prompt="abc", max_tokens=value)
            denied(await client.post("completions", json=body), 429, "rate_limit_exceeded")
        assert not gateway.backend._scenarios
        for _ in range(2):
            body = dict(model="sdk-model", prompt="abc", max_tokens=27)
            response = await client.post("completions", json=body)
            assert response.status_code == 200, response.text
        denied(await client.post("completions", json=body), 429, "rate_limit_exceeded")
        assert len(gateway.backend.scenario("abc").requests) == 2
    async with live(lambda s: s.replace("request_burst = 16", "request_burst = 1")
                     .replace("requests_per_minute = 120", "requests_per_minute = 30")) as (_, client):
        assert (await client.get("models")).status_code == 200
        response = await client.get("models")
        denied(response, 429, "rate_limit_exceeded")
        assert 1 <= int(response.headers["Retry-After"]) <= 2
        await asyncio.sleep(2.05)
        assert (await client.get("models")).status_code == 200
    print("PASS endpoint grants, token reservation, refund, exhaustion and request refill")


def scoped_key(model, endpoint, key):
    digest = hashlib.sha256()
    for part in (b"a3s.gateway.prompt-cache-key.v1", UUID(CREDENTIAL_ID).bytes, UUID(model).bytes,
                 endpoint.encode(), key.encode()):
        digest.update(len(part).to_bytes(8, "big"))
        digest.update(part)
    return "a3s-gw-pcache-v1:" + digest.hexdigest()


async def routing():
    second_model = "7" + MODEL_ID[1:]
    second_target = "8" + TARGET_ID[1:]

    def multiroute(text):
        model = text[text.index('    models "'):text.index("    grants")]
        target = model[model.index('      targets "'):model.rindex("    }")]
        other = target.replace(TARGET_ID, second_target).replace("internal-conformance-model", "other")
        weighted = model.replace(target, target + other.replace("weight = 1", "weight = 2"))
        first = target.replace(TARGET_ID, "9" + TARGET_ID[1:]).replace("model-service", "default-service")
        failover = model.replace(target, first + target.replace("priority = 0", "priority = 1"))
        failover = failover.replace("sdk-model", "alias").replace(MODEL_ID, second_model)
        return text.replace(model, weighted + failover).replace('["sdk-model"]', '["sdk-model", "alias"]')

    async with live(multiroute) as (gateway, client):
        catalog = await client.get("models")
        assert [m["id"] for m in catalog.json()["data"]] == ["alias", "sdk-model"]
        caller = "tenant-hint-模型"
        for alias, model_id in (("sdk-model", MODEL_ID), ("alias", second_model)):
            for i in range(3 if alias == "sdk-model" else 1):
                body = dict(model=alias, prompt=["你好", "alpha", "beta"], prompt_cache_key=caller, max_tokens=8)
                response = await client.post("completions", json=body)
                assert response.status_code == 200, response.text
                sent = gateway.backend.scenario("completion").requests[-1]
                assert sent.body["prompt_cache_key"] == scoped_key(model_id, "completions", caller)
                assert TEST_API_KEY not in str(sent.headers)
                assert sent.body["prompt"] == body["prompt"]
        mapped = [r.body["model"] for r in gateway.backend.scenario("completion").requests]
        assert sorted(mapped[:3]) == ["internal-conformance-model", "other", "other"], mapped
        assert mapped[3:] == ["internal-conformance-model"], mapped
        response = await client.post("embeddings", json=dict(model="sdk-model", input=["hello", "你好"],
                                                            prompt_cache_key=caller))
        assert response.status_code == 200, response.text
        sent = gateway.backend.scenario("embedding").requests[-1]
        assert sent.body["prompt_cache_key"] == scoped_key(MODEL_ID, "embeddings", caller)
    print("PASS sorted model grants, weighted routing, priority failover and scoped cache keys")


async def main():
    for check in (routing, boundaries, policies, budgets):
        await check()


if __name__ == "__main__":
    os.environ["KFIK_BINARY"] = str(Path(sys.argv[1]).resolve())
    asyncio.run(main())
