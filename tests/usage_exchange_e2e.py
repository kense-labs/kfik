"""Exercise durable inference events using the official SDK fixture and two gateway builds."""

import argparse
import asyncio
import base64
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
from uuid import uuid4


async def exercise(gateway, suite, directory, expected_retained, endpoint=None, inspect=None):
    import httpx
    from openai import AsyncOpenAI

    class DurableHarness(suite.GatewayHarness):
        def _bootstrap_acl(self):
            bootstrap = super()._bootstrap_acl()
            spool = f'directory = "{directory}"'
            if endpoint is not None:
                token_env = "KFIK_CONFORMANCE_ADMIN_TOKEN" if "KFIK_CONFORMANCE_ADMIN_TOKEN" in bootstrap else "KGATEWAY_CONFORMANCE_ADMIN_TOKEN"
                spool += (
                    f' cloud_ingest_endpoint = "{endpoint}"'
                    f' cloud_ingest_token_env = "{token_env}"'
                )
            return bootstrap.replace(
                f'managed {{ gateway_id = "{suite.GATEWAY_ID}" }}',
                f'managed {{ gateway_id = "{suite.GATEWAY_ID}" usage_spool {{ {spool} }} }}',
                1,
            )

    os.environ["KFIK_BINARY"] = os.environ["KGATEWAY_BINARY"] = str(gateway)
    harness = DurableHarness(2)
    try:
        await harness.start()
        headers = {"Authorization": f"Bearer {suite.TEST_ADMIN_TOKEN}"}
        async with httpx.AsyncClient(timeout=5) as node:
            async with AsyncOpenAI(
                api_key=suite.TEST_API_KEY, base_url=harness.base_url, max_retries=0, timeout=5
            ) as client:
                response = await client.chat.completions.create(
                    model="sdk-model",
                    messages=[{"role": "user", "content": "non-stream"}],
                )
                assert response.choices[0].message.content == "hello world"
            async def health_status():
                result = await node.get(harness._management_url("/health"), headers=headers)
                result.raise_for_status()
                return result.json()["usage_spool"]

            if inspect is not None:
                await inspect(health_status)
            async with asyncio.timeout(12):
                while True:
                    health = await health_status()
                    if health["retained_records"] == expected_retained:
                        break
                    await asyncio.sleep(0.05)
            assert health["next_sequence"] == 5 and health["writable"], health
            return health["boot_epoch"]
    finally:
        await harness.close()


async def verify_upload(writer, reader, suite, directory):
    submitted = asyncio.Queue()
    mode = "invalid"
    watermark = None
    received = {}

    async def collector(connection, response):
        try:
            request = await connection.readuntil(b"\r\n\r\n")
            method, *fields = request.decode("ascii").strip().split("\r\n")
            headers = {key.lower(): value for key, value in (line.split(": ", 1) for line in fields)}
            assert method == "POST /collect HTTP/1.1", method
            assert headers["authorization"] == "Bearer " + suite.TEST_ADMIN_TOKEN
            assert headers["content-type"] == "application/json"
            batch = json.loads(await connection.readexactly(int(headers["content-length"])))
            assert batch["schema"] == "a3s.gateway.usage-batch.v1", batch
            assert batch["gateway_id"] == suite.GATEWAY_ID
            records = batch["records"]
            assert records
            for record in records:
                payload = base64.b64decode(record["payload_base64"], validate=True)
                assert hashlib.sha256(payload).hexdigest() == record["payload_sha256"]
                assert b"non-stream" not in payload and b"a3s_inf_" not in payload
            receipt = {
                "schema": "a3s.gateway.usage-batch-receipt.v1",
                "gateway_id": suite.GATEWAY_ID,
                "batch_id": batch["batch_id"],
            }
            disposition = mode
            if disposition == "invalid":
                receipt["batch_id"] = str(uuid4())
                receipt["acknowledged_through"] = records[-1]["cursor"]
            elif disposition == "partial":
                receipt["acknowledged_through"] = records[1]["cursor"]
            elif disposition == "final":
                receipt["acknowledged_through"] = records[-1]["cursor"]
                for record in records:
                    key = record["event_id"]
                    assert received.setdefault(key, record) == record
            await submitted.put((disposition, batch))
            body = json.dumps(receipt).encode()
            response.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
                + f"Content-Length: {len(body)}\r\n\r\n".encode() + body
            )
            await response.drain()
        finally:
            response.close()
            await response.wait_closed()

    async def await_submission(disposition):
        async with asyncio.timeout(12):
            while True:
                current, batch = await submitted.get()
                if current == disposition:
                    return batch

    async def partial(health_status):
        nonlocal mode, watermark
        original = await await_submission("invalid")
        health = await health_status()
        assert health["retained_records"] == 4 and "acknowledged_through" not in health, health
        mode = "partial"
        retransmission = await await_submission("partial")
        assert original["records"] == retransmission["records"]
        watermark = retransmission["records"][1]["cursor"]
        mode = "hold"
        pending = await await_submission("hold")
        assert pending["after"] == watermark
        assert pending["records"] == original["records"][2:]
        health = await health_status()
        assert health["acknowledged_through"] == watermark
        assert health["oldest_retained_cursor"] == pending["records"][0]["cursor"]
        for record in retransmission["records"][:2]:
            received[record["event_id"]] = record

    async def complete(health_status):
        replay = await await_submission("final")
        assert replay["after"] == watermark
        assert replay["records"][0]["cursor"]["sequence"] == 3
        async with asyncio.timeout(12):
            while True:
                health = await health_status()
                if health["retained_records"] == 0:
                    break
                await asyncio.sleep(0.05)
        assert "oldest_retained_cursor" not in health
        assert health["acknowledged_through"]["sequence"] == 4
        if writer == reader:
            active = directory / f"epoch-{health['boot_epoch']}.jsonl"
            lines = active.read_bytes().splitlines()
            assert len(lines) == 1 and json.loads(lines[0])["first_sequence"] == 5
            print("PASS GW-36 acknowledged active segment compacted through sequence 4")

    async with await asyncio.start_server(collector, "127.0.0.1", 0) as server:
        endpoint = f"http://127.0.0.1:{server.sockets[0].getsockname()[1]}/collect"
        first = await exercise(writer, suite, directory, 2, endpoint, partial)
        mode = "final"
        second = await exercise(reader, suite, directory, 0, endpoint, complete)
        assert first != second
    assert len(received) == 8, received
    print(f"PASS {writer} -> {reader} replayed all eight records across invalid and partial receipts")


async def verify_recovery(writer, reader, suite, directory):
    first = await exercise(writer, suite, directory, 4)
    second = await exercise(writer, suite, directory, 8)
    manifest_path = directory / "manifest.json"
    manifest = json.loads(manifest_path.read_bytes())
    old, compacted = manifest["epochs"]
    assert old["boot_epoch"] == first and compacted["boot_epoch"] == second
    old["phase"] = "gc"
    compacted.update(phase="cp", first_sequence="0000000000000003", compacted_last_sequence="0000000000000004")
    manifest["acknowledged_through"] = {"boot_epoch": second, "sequence": "0000000000000002"}
    source_file = directory / compacted["file"]
    header, _, _, *records = source_file.read_bytes().splitlines(keepends=True)
    content = (json.dumps({**json.loads(header), "first_sequence": 3}) + "\n").encode() + b"".join(records)
    staging = directory / f".{compacted['file']}.compact"
    staging.write_bytes(content)
    staging.chmod(0o600)
    manifest_path.write_text(json.dumps(manifest) + "\n")

    async def inspect(health_status):
        health = await health_status()
        assert health["acknowledged_through"] == {"boot_epoch": second, "sequence": 2}
        assert health["oldest_retained_cursor"] == {"boot_epoch": second, "sequence": 3}

    third = await exercise(reader, suite, directory, 6, inspect=inspect)
    recovered = json.loads(manifest_path.read_bytes())["epochs"]
    assert [epoch["boot_epoch"] for epoch in recovered] == [second, third]
    assert all(epoch["phase"] == "ready" for epoch in recovered)
    assert not (directory / old["file"]).exists()
    assert not staging.exists() and source_file.read_bytes() == content
    print(f"PASS {writer} -> {reader} recovered retiring and compacting usage epochs")

    if writer == reader:
        # Interrupt after the GC checkpoint but before deletion. The epoch
        # acknowledged in a single batch was never partially compacted.
        manifest = json.loads(manifest_path.read_bytes())
        manifest["acknowledged_through"] = {"boot_epoch": third, "sequence": "0000000000000004"}
        for epoch in manifest["epochs"]:
            epoch["phase"] = "gc"
        manifest["epochs"][-1]["compacted_last_sequence"] = "0000000000000004"
        manifest_path.write_text(json.dumps(manifest))
        latest = await exercise(reader, suite, directory, 4)
        after = json.loads(manifest_path.read_bytes())
        assert after["acknowledged_through"] == manifest["acknowledged_through"]
        assert [e["boot_epoch"] for e in after["epochs"]] == [latest]
        assert all(not (directory / e["file"]).exists() for e in manifest["epochs"])
        print("PASS whole-segment ACK resumed interrupted GC and preserved the last confirmed cursor")


def validate(directory, boots):
    records_seen = set()
    for boot in boots:
        path = directory / f"epoch-{boot}.jsonl"
        header, *lines = path.read_bytes().splitlines()
        assert json.loads(header)["boot_epoch"] == boot
        expected = ["request_started", "attempt_started", "attempt_terminal", "request_terminal"]
        seen = []
        for sequence, line in enumerate(lines, start=1):
            record = json.loads(line)
            assert record["boot_epoch"] == boot and record["sequence"] == sequence, record
            assert record["event_id"] not in records_seen
            records_seen.add(record["event_id"])
            payload = base64.b64decode(record["payload_base64"], validate=True)
            assert hashlib.sha256(payload).hexdigest() == record["payload_sha256"]
            assert b"non-stream" not in payload and b"a3s_inf_" not in payload
            event = json.loads(payload)
            assert event["schema"] == "a3s.gateway.usage-lifecycle.v1", event
            if event["kind"].endswith("_terminal"):
                assert event["outcome"] == "succeeded" and event["http_status"] == 200
                assert event["total_tokens"] == 3, event
            seen.append(event["kind"])
        assert seen == expected, seen


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("writer", type=Path)
    parser.add_argument("reader", type=Path)
    parser.add_argument("--rust-repo", required=True, type=Path)
    scenario = parser.add_mutually_exclusive_group()
    scenario.add_argument("--upload", action="store_true")
    scenario.add_argument("--recover-staging", action="store_true")
    args = parser.parse_args()
    sys.path.insert(0, str(args.rust_repo.resolve() / "tests/openai_sdk"))
    import harness as suite

    with tempfile.TemporaryDirectory(prefix="kgateway-usage-exchange-") as scratch:
        directory = Path(scratch) / "usage"
        writer = args.writer.resolve(strict=True)
        reader = args.reader.resolve(strict=True)
        if args.upload:
            await verify_upload(writer, reader, suite, directory)
            return
        if args.recover_staging:
            await verify_recovery(writer, reader, suite, directory)
            return
        first = await exercise(writer, suite, directory, 4)
        second = await exercise(reader, suite, directory, 8)
        assert first != second
        validate(directory, [first, second])
        print(f"PASS {args.writer} -> {args.reader} retained eight verified usage records")


if __name__ == "__main__":
    asyncio.run(main())
