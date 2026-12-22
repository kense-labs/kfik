"""Measure QUIC syscall counts on a fixed number of concurrent requests."""
import argparse
import hashlib
import json
import tempfile
import time
from pathlib import Path

from paired_protocols import configure, running, wait_ready
from quic_client import QuicClient


def exercise(port):
    with QuicClient(port) as client:
        client.open(b'\x00\x04\x00', uni=True)
        for _ in range(64):
            streams = [client.request(b'/benchmark') for _ in range(16)]
            for stream in streams:
                result = client.read_all(stream)
                assert result.startswith(b'\x01') and result.endswith(b'\x00\x02ok'), result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=Path)
    parser.add_argument('out', type=Path)
    args = parser.parse_args()
    root = args.out
    root.mkdir()
    with tempfile.TemporaryDirectory() as td, running(['bench_upstream'], '4-5', root / 'backend.log'):
        config = Path(td)
        configure(config)
        trace = root / 'syscalls.txt'
        names = 'sendmmsg,recvmmsg,sendmsg,recvmsg,sendto,recvfrom,poll,ppoll,getpid'
        command = ['strace', '-D', '-f', '-c', '-e', 'trace=' + names, '-o', trace,
                   args.binary, '--config', config / 'gateway.acl']
        with running(command, '0-3', root / 'gateway.log') as proxy:
            wait_ready(proxy, root / 'ready.log')
            exercise(18443)
        for _ in range(100):
            if trace.exists() and 'total' in trace.read_text():
                break
            time.sleep(.05)
        else:
            raise RuntimeError('missing strace summary')
        calls = {cols[-1]: int(cols[3]) for cols in map(str.split, trace.read_text().splitlines())
                 if cols and cols[-1] in names.split(',')}
        assert calls['recvmmsg'] > 0 and calls['sendmmsg'] > 0
        counts = dict(requests=1024, readinessProbes=4, concurrent=16, calls=calls,
                      sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest())
        (root / 'summary.json').write_text(json.dumps(counts, indent=2))
        print(counts)


if __name__ == '__main__':
    main()
