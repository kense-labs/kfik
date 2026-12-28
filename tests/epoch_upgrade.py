"""Round-trip managed inference epochs with real gateway processes and the SDK HTTP fixture."""

import argparse
import asyncio
from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from gateway_upgrade import ports, wait_for
from managed_snapshot_e2e import NODE_TOKEN, PREFIX, envelope, gateway, request
from usage_exchange_e2e import validate

sys.path.insert(0, str(Path(__file__).resolve().parent / "openai_sdk"))
from harness import GATEWAY_ID, TEST_API_KEY, GatewayHarness


class EpochHarness(GatewayHarness):
    def __init__(self, spool):
        super().__init__()
        self.spool = spool

    def _bootstrap_acl(self):
        return super()._bootstrap_acl().replace(
            f'managed {{ gateway_id = "{GATEWAY_ID}" }}',
            f'managed {{ gateway_id = "{GATEWAY_ID}" usage_spool {{ directory = "{self.spool}" }} }}',
        ).replace("KFIK_CONFORMANCE_ADMIN_TOKEN", "SNAPSHOT_TEST_NODE_TOKEN")


def reject_corrupt_epoch(spool, config, epoch, binaries, scratch):
    # Inject a damaged payload digest only in an offline copy of the queue.
    damaged = scratch / "invalid-spool"
    shutil.copytree(spool, damaged)
    path = damaged / f"epoch-{epoch}.jsonl"
    raw = path.read_bytes()
    digest = json.loads(raw.splitlines()[1])["payload_sha256"].encode()
    broken = raw.replace(digest, b"0" * 64, 1)
    assert broken != raw
    path.write_bytes(broken)
    manifest = (damaged / "manifest.json").read_bytes()
    test_config = scratch / "invalid.acl"
    test_config.write_text(config.read_text().replace(str(spool), str(damaged)))
    for binary in binaries:
        result = subprocess.run(
            [binary, "--config", test_config], capture_output=True, timeout=10,
            env={**os.environ, "SNAPSHOT_TEST_NODE_TOKEN": NODE_TOKEN},
        )
        assert result.returncode == 1 and b"could not recover managed usage spool" in result.stderr
        assert path.read_bytes() == broken and (damaged / "manifest.json").read_bytes() == manifest


def run(harness, old, new, directory, restored):
    evidence = directory / "evidence.json"
    epochs = json.loads(evidence.read_text())["epochs"] if restored else []
    assert len(epochs) == (4 if restored else 0)
    validate(harness.spool, epochs)
    for binary in ([old] if restored else [old, new, old, new]):
        harness.management_port, harness.traffic_port = ports()
        node = f"http://127.0.0.1:{harness.management_port}"
        config = directory / "bootstrap.acl"
        config.write_text(harness._bootstrap_acl())
        auth = f"Bearer {NODE_TOKEN}"

        def status():
            code, raw = request(node + PREFIX + "/health", token=auth)
            assert code == 200
            return json.loads(raw)["usage_spool"]

        with gateway(binary, config, node, directory / f"boot-{len(epochs)}.log") as health:
            spool = health["usage_spool"]
            assert spool["gateway_id"] == GATEWAY_ID and spool["boot_epoch"] not in epochs
            assert spool["next_sequence"] == 1 and spool["retained_records"] == 4 * len(epochs)
            expires = (datetime.now(UTC) + timedelta(minutes=15)).isoformat()
            snapshot = envelope(GATEWAY_ID, 1, None, harness._snapshot_acl(expires))
            snapshot["expires_at"] = expires
            code, raw = request(node + PREFIX + "/snapshots/apply", body=snapshot, token=auth)
            assert code == 200 and json.loads(raw)["ready"], code
            code, raw = request(harness.base_url + "/chat/completions", token=f"Bearer {TEST_API_KEY}",
                                body={"model": "sdk-model", "messages": [{"role": "user", "content": "non-stream"}]})
            assert code == 200 and json.loads(raw)["choices"][0]["message"]["content"] == "hello world", code
            epochs.append(spool["boot_epoch"])
            wait_for(lambda: status()["retained_records"] == 4 * len(epochs), "missing lifecycle event")
            current = status()
            assert current["writable"] and current["next_sequence"] == 5
            assert current["oldest_retained_cursor"] == {"boot_epoch": epochs[0], "sequence": 1}
        validate(harness.spool, epochs)
        print("PASS managed epochs", len(epochs), "retained records", 4 * len(epochs), flush=True)
    summary = {"epochs": epochs, "retained_records": 4 * len(epochs)}
    if not restored:
        with tempfile.TemporaryDirectory(dir=directory) as temp:
            reject_corrupt_epoch(harness.spool, config, epochs[0], (old, new), Path(temp))
        summary["corrupt_epoch_rejected"] = ["1.5.0", "1.5.2"]
    output = directory / "restored.json" if restored else evidence
    output.write_text(json.dumps(summary, indent=2) + "\n")


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("old", type=Path)
    parser.add_argument("new", type=Path)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--verify-restored", action="store_true")
    args = parser.parse_args()
    for binary, version in ((args.old, "1.5.0"), (args.new, "1.5.2")):
        assert subprocess.check_output([binary, "--version"], text=True).split()[:2] == ["kfik", version]
    directory = args.directory.resolve()
    if not args.verify_restored:
        directory.mkdir(parents=True)
    harness = EpochHarness(directory / "spool")
    await harness.backend.start()
    try:
        await asyncio.to_thread(run, harness, args.old.resolve(), args.new.resolve(), directory, args.verify_restored)
    finally:
        await harness.backend.close()


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions must be enabled")
    asyncio.run(main())
