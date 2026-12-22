"""Count trace-related process ID syscalls on an exact number of live requests."""
import hashlib
import http.client
import json
import re
import sys
import tempfile
import time
from pathlib import Path

from paired_protocols import configure, running, wait_ready


def exercise():
    ids = set()
    spans = set()
    traces = set()
    client = http.client.HTTPConnection('127.0.0.1', 18081, timeout=5)
    try:
        for i in range(1000):
            client.request('GET', '/benchmark')
            reply = client.getresponse()
            assert reply.status == 200 and reply.read() == b'ok'
            rid = reply.getheader('x-request-id')
            trace = reply.getheader('traceparent')
            assert re.fullmatch('[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}', rid)
            assert re.fullmatch('00-[0-9a-f]{32}-[0-9a-f]{16}-01', trace)
            _, tid, span, _ = trace.split('-')
            assert rid not in ids and tid not in traces and span not in spans
            assert int(tid, 16) and int(span, 16)
            ids.add(rid)
            spans.add(span)
            traces.add(tid)
        parent = '00-0123456789abcdef0123456789abcdef-0123456789abcdef-00'
        client.request('GET', '/benchmark', headers={'traceparent': parent, 'x-request-id': 'upstream-id'})
        reply = client.getresponse()
        assert reply.status == 200 and reply.read() == b'ok'
        child = reply.getheader('traceparent')
        assert child[:36] == parent[:36] and child.endswith('-00') and child[36:52] != parent[36:52]
        assert reply.getheader('x-request-id') == 'upstream-id'
    finally:
        client.close()


def main(binary, root):
    root.mkdir()
    with tempfile.TemporaryDirectory() as tmp, running(['bench_upstream'], '4-5', root / 'backend.log'):
        config = Path(tmp)
        configure(config)
        trace = root / 'syscalls.txt'
        command = ['strace', '-D', '-f', '-c', '-e', 'trace=getpid', '-o', trace,
                   binary, '--config', config / 'gateway.acl']
        with running(command, '0-3', root / 'gateway.log') as proxy:
            wait_ready(proxy, root / 'ready.log')
            exercise()
        for _ in range(100):
            if trace.exists() and 'total' in trace.read_text():
                break
            time.sleep(.05)
        result = next(line for line in trace.read_text().splitlines() if line.endswith('getpid'))
        counts = dict(requests=1001, readinessProbes=4, getpid=int(result.split()[3]),
                      sha256=hashlib.sha256(binary.read_bytes()).hexdigest())
        (root / 'summary.json').write_text(json.dumps(counts, indent=2))
        print(counts)


if __name__ == '__main__':
    main(Path(sys.argv[1]), Path(sys.argv[2]))
