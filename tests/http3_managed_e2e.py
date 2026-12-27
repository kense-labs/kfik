"""Verify HTTP/3 managed inference against the SDK fixture using the standard library."""
from base64 import b64decode
from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from urllib.parse import urlencode

from quic_client import QuicClient
from http3_quic_e2e import check_incremental_sse, curl_supports_http3, free_port, gen_cert, run_curl, start_backend

sys.path.insert(0, str(Path(__file__).resolve().parent / 'openai_sdk'))
from harness import GATEWAY_ID, TEST_ADMIN_TOKEN, TEST_API_KEY, GatewayHarness


class ManagedGateway(GatewayHarness):
    def __init__(self, directory, address):
        super().__init__()
        self.backend = SimpleNamespace(address=address)
        self.traffic_port = free_port()
        self.management_port = free_port()
        self.usage = directory / 'usage'
        self.cert, self.key = gen_cert(directory, 'managed', 'localhost')

    def _bootstrap_acl(self):
        source = super()._bootstrap_acl()
        managed = f'managed {{ gateway_id = "{GATEWAY_ID}" usage_spool {{ directory = "{self.usage}" }} }}'
        tls = f'http3 = true tls {{ cert_file = "{self.cert}" key_file = "{self.key}" }}'
        return (source.replace(f'managed {{ gateway_id = "{GATEWAY_ID}" }}', managed)
                .replace('entrypoints "web" {', 'entrypoints "web" { ' + tls + '\n'))

    def admin(self, resource, payload=None, expected=200):
        headers = {'Authorization': 'Bearer ' + TEST_ADMIN_TOKEN, 'Content-Type': 'application/json'}
        with closing(http.client.HTTPConnection('127.0.0.1', self.management_port, timeout=5)) as httpd:
            body = json.dumps(payload).encode() if payload else None
            httpd.request('POST' if body else 'GET', '/api/gateway/' + resource, body, headers)
            response = httpd.getresponse()
            content = response.read()
            assert response.status == expected, (resource, response.status, content)
            return json.loads(content)

    def apply(self, proc):
        deadline = time.monotonic() + 10
        while proc.poll() is None and time.monotonic() < deadline:
            try:
                self.admin('health')
                break
            except ConnectionRefusedError:
                time.sleep(.025)
        else:
            raise RuntimeError('management endpoint unavailable')
        now = datetime.now(timezone.utc).replace(microsecond=0)
        expiry = (now + timedelta(minutes=15)).isoformat().replace('+00:00', 'Z')
        acl = self._snapshot_acl(expiry).replace('request_timeout = "2s"', 'request_timeout = "10s"')
        digest = 'sha256:' + hashlib.sha256(acl.encode()).hexdigest()
        revision = dict(gateway_id=GATEWAY_ID, revision=1, snapshot_digest=digest)
        self.first = dict(revision, schema='a3s.gateway.managed-snapshot.v1', expected_revision=None,
                          issued_at=(now - timedelta(seconds=1)).isoformat().replace('+00:00', 'Z'),
                          expires_at=expiry, acl=acl)
        self.admin('snapshots/apply', self.first)
        assert self.admin('snapshots/status?' + urlencode(revision))['ready'] is True
        url = f'https://127.0.0.1:{self.traffic_port}/v1/models'
        probe = run_curl(['--http3-only', '--fail-with-body', '-H', f'Authorization: Bearer {TEST_API_KEY}', url])
        assert probe.returncode == 0 and b'sdk-model' in probe.stdout, (probe.stderr, probe.stdout)

    def cancel(self, server):
        server.cancelled.clear()
        payload = dict(model='sdk-model', stream=True, gate='cancel',
                       messages=[dict(role='user', content='test')], max_tokens=10)
        authorization = f'Bearer {TEST_API_KEY}'.encode()
        url = f'https://127.0.0.1:{self.traffic_port}/v1/models'
        with QuicClient(self.traffic_port) as peer:
            peer.open(b'\x00\x04\x00', uni=True)
            stream = peer.post_json(b'/v1/chat/completions', payload, [(b'authorization', authorization)])
            assert b'hello ' in peer.read_until(stream, b'hello ')
            for protocol, version in (('--http3-only', b'3'), ('--http2', b'2'), ('--http1.1', b'1.1')):
                check = run_curl([protocol, '-w', '%{http_code}:%{http_version}',
                                  '-H', f'Authorization: Bearer {TEST_API_KEY}', url])
                assert check.returncode == 0 and check.stdout.endswith(b'429:' + version), (protocol, check.stdout)
                assert b'concurrency_limit_exceeded' in check.stdout, check.stdout
            peer.cancel(stream)
            deadline = time.monotonic() + 5
            while not server.cancelled.is_set() and time.monotonic() < deadline:
                peer.pump()
            assert server.cancelled.is_set(), 'managed upstream still occupied after STOP_SENDING'
            denied = peer.read_all(peer.request(b'/v1/models'))
            assert b'sdk-model' not in denied and b'invalid_api_key' in denied and b'401' in denied

    def revoke(self):
        acl = self.first['acl'].replace('revoked = false', 'revoked = true')
        assert acl != self.first['acl']
        second = dict(self.first, revision=2, expected_revision=1, acl=acl,
                      snapshot_digest='sha256:' + hashlib.sha256(acl.encode()).hexdigest())
        headers = [(b'authorization', f'Bearer {TEST_API_KEY}'.encode())]
        with QuicClient(self.traffic_port) as peer:
            peer.open(b'\x00\x04\x00', uni=True)
            assert b'sdk-model' in peer.read_all(peer.request(b'/v1/models', headers=headers))
            self.admin('snapshots/apply', second)
            self.admin('snapshots/apply', self.first, expected=409)
            deadline = time.monotonic() + 3
            while True:
                response = peer.read_all(peer.request(b'/v1/models', headers=headers))
                assert b'sdk-model' not in response, 'revoked key still admitted'
                if b'invalid_api_key' in response and b'401' in response:
                    break
                assert b'Managed snapshot changed' in response and time.monotonic() < deadline
                time.sleep(.02)

    def verify_usage(self):
        deadline = time.monotonic() + 5
        while True:
            events = [json.loads(b64decode(row['payload_base64']))
                      for p in self.usage.glob('epoch-*.jsonl')
                      for row in (json.loads(line) for line in p.read_text().splitlines())
                      if 'payload_base64' in row]
            terminals = [e for e in events if e['kind'] in ('request_terminal', 'attempt_terminal')]
            if len(terminals) >= 4 or time.monotonic() >= deadline:
                break
            time.sleep(.05)
        for kind in ('request_terminal', 'attempt_terminal'):
            matches = [e for e in terminals if e['kind'] == kind]
            assert sorted(e['outcome'] for e in matches) == ['disconnected', 'succeeded'], (kind, matches)
            event = next(e for e in matches if e['outcome'] == 'succeeded')
            assert event['outcome'] == 'succeeded' and event['total_tokens'] == 40, event


def main(binary):
    if not curl_supports_http3():
        print('SKIP: curl does not support --http3-only in this environment')
        return
    with tempfile.TemporaryDirectory(prefix='kfik-h3-managed-') as td:
        root = Path(td)
        server, _ = start_backend('managed')
        try:
            gateway = ManagedGateway(root, server.server_address)
            path = root / 'gateway.acl'
            path.write_text(gateway._bootstrap_acl())
            env = dict(os.environ, KFIK_CONFORMANCE_ADMIN_TOKEN=TEST_ADMIN_TOKEN)
            proc = subprocess.Popen([binary, '--config', path], env=env, cwd=td)
            try:
                gateway.apply(proc)
                gateway.cancel(server)
                check_incremental_sse(gateway.traffic_port, server, True, 'sdk-model', TEST_API_KEY)
                gateway.verify_usage()
                gateway.revoke()
            finally:
                server.release_tail.set()
                proc.terminate()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise
        finally:
            server.shutdown()
            server.server_close()
    print('PASS managed HTTP/3 SSE, cross-protocol grant, cancellation, terminal usage and 40 tokens')


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve())
