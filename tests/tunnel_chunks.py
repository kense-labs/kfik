"""Count nonblocking Linux tunnel reads for a fixed, byte-checked large transfer."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import json
from pathlib import Path
import re
import socket
import tempfile
import threading
import time

from paired_protocols import running
from tunnel_flow import read_exact

SIZE = 256 * 1024
PEERS = 8
ROUNDS = 128


def serve(peer):
    with peer:
        peer.settimeout(10)
        for _ in range(ROUNDS):
            peer.sendall(read_exact(peer, SIZE))
        assert peer.recv(1) == b''


def exercise(index, barrier):
    with socket.create_connection(('127.0.0.1', 19081), timeout=10) as peer:
        barrier.wait(10)
        for turn in range(ROUNDS):
            body = (index * ROUNDS + turn).to_bytes(4, 'big') * (SIZE // 4)
            peer.sendall(body)
            assert read_exact(peer, len(body)) == body
        peer.shutdown(socket.SHUT_WR)
        assert peer.recv(1) == b''


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=Path)
    parser.add_argument('out', type=Path)
    args = parser.parse_args()
    root = args.out
    root.mkdir()
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as server:
        temp = Path(tmp)
        server.bind(('127.0.0.1', 0))
        server.listen(PEERS)
        server.settimeout(10)
        config = temp / 'gateway.acl'
        config.write_text(f'''
entrypoints "stream" {{ address = "127.0.0.1:19081" protocol = "tcp" tcp_service = "echo" }}
services "echo" {{ load_balancer {{ servers = [{{ url = "tcp://127.0.0.1:{server.getsockname()[1]}" }}] }} }}
''')
        cmd = ['strace', '-D', '-ff', '-s', '0', '-e', 'trace=recvfrom', '-o', temp / 'trace',
               args.binary, '--config', config]
        with running(cmd, '0-3', root / 'gateway.log'), ThreadPoolExecutor(max_workers=PEERS * 2) as pool:
            barrier = threading.Barrier(PEERS)
            futures = [pool.submit(exercise, i, barrier) for i in range(PEERS)]
            for _ in range(PEERS):
                futures.append(pool.submit(serve, server.accept()[0]))
            for future in futures:
                future.result()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            traces = sorted(temp.glob('trace.*'))
            if traces and all('+++ exited with 0 +++' in path.read_text() for path in traces):
                break
            time.sleep(.05)
        else:
            raise RuntimeError('incomplete strace')
        sizes = Counter()
        result = re.compile(r'recvfrom\((\d+), .*?, (\d+), MSG_DONTWAIT, NULL, NULL\)\s+= (-?\d+)')
        with gzip.open(root / 'reads.jsonl.gz', 'wt') as log:
            for trace in traces:
                for line in trace.read_text().splitlines():
                    if 'MSG_DONTWAIT' not in line:
                        continue
                    match = result.search(line)
                    if not match:
                        raise ValueError(line)
                    fd, limit, received = map(int, match.groups())
                    if limit < 131072:
                        continue
                    if received < 0 and 'EAGAIN' not in line:
                        raise ValueError(line)
                    sizes[limit, received] += 1
                    print(json.dumps([int(trace.suffix[1:]), fd, limit, received]), file=log)
        rows = {}
        for limit in sorted({k[0] for k in sizes}):
            counts = {n: count for (cap, n), count in sizes.items() if cap == limit}
            rows[limit] = dict(reads=sum(counts.values()), full=counts.get(limit, 0),
                               wouldBlock=counts.get(-1, 0), eof=counts.get(0, 0),
                               bytes=sum(max(0, n) * count for n, count in counts.items()))
        expected = PEERS * ROUNDS * SIZE * 2
        # The initial batch and pre-handoff reads are outside the large path.
        received = sum(row['bytes'] for row in rows.values())
        assert expected - PEERS * SIZE * 2 <= received <= expected, (expected, received)
        data = dict(binarySha256=hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                    payloadSize=SIZE, peers=PEERS, rounds=ROUNDS, expectedBytes=expected, largeReads=rows)
        (root / 'summary.json').write_text(json.dumps(data, indent=2))
        print(data)


if __name__ == '__main__':
    main()
