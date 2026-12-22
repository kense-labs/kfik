"""Exercise repeated QUIC connection setup and sustained multiplexing on loopback."""
import argparse
import hashlib
import json
import tempfile
import time
from pathlib import Path

from paired_protocols import configure, running, scheduled_trial, wait_ready


def snapshot(pid):
    rows = Path('/proc/net/snmp').read_text().splitlines()
    names, counts = [line.split()[1:] for line in rows if line.startswith('Udp:')]
    status = Path(f'/proc/{pid}/status').read_text()
    return dict(timestamp=time.monotonic(), udp=dict(zip(names, map(int, counts))),
                rssKiB=int(status.split('VmRSS:')[1].split()[0]),
                fds=len(list(Path(f'/proc/{pid}/fd').iterdir())))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=Path)
    parser.add_argument('client', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    root = args.output
    root.mkdir()
    hashes = {str(b): hashlib.sha256(b.read_bytes()).hexdigest() for b in (args.binary, args.client)}
    (root / 'hashes.json').write_text(json.dumps(hashes, indent=2))
    failed = 0
    with tempfile.TemporaryDirectory() as tmp, running(['bench_upstream'], '4-5', root / 'origin.log'):
        cfg = Path(tmp)
        configure(cfg)
        with running([args.binary, '--config', cfg / 'gateway.acl'], '0-3', root / 'proxy.log') as proc:
            wait_ready(proc, root / 'ready.log')
            for index, duration in enumerate([1] * 30 + [60]):
                path = root / f'{index:02d}.json'
                start = snapshot(proc.pid)
                data, rc = scheduled_trial(proc, 'https-http3', duration, args.client, path)
                end = snapshot(proc.pid)
                with (root / 'process.jsonl').open('a') as log:
                    print(json.dumps(dict(index=index, duration=duration, start=start, end=end, status=rc)), file=log)
                failed += int(bool(rc or data['errors'] or not data['operations'] or data['saturated']))
                print(index, rc, data['operations'], data['errors'], data['connections'], data['p99_latency_us'],
                      end['rssKiB'], end['fds'], end['udp']['RcvbufErrors'] - start['udp']['RcvbufErrors'], flush=True)
            time.sleep(2)
            (root / 'idle.json').write_text(json.dumps(snapshot(proc.pid)))
    raise SystemExit(bool(failed))


if __name__ == '__main__':
    main()
