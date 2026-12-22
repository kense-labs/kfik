"""Collect batch widths from a Linux build instrumented with tunnel_observe.c."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile

from paired_protocols import LAYOUTS, configure, running, scheduled_trial, wait_ready


def aggregate(log):
    pollers = [json.loads(line) for line in log.read_text().splitlines() if line.startswith('{"epoll":')]
    # The HTTP and UDP loops use the same wait primitive. Only tunnel workers
    # invoke the forwarding batch. Keep the other pollers in the raw log.
    workers = [row for row in pollers if any(row['batches'])]
    if not workers:
        raise RuntimeError(f'no tunnel counters found in {log}')
    totals = {item: sum(row[item] for row in workers)
              for item in ('writable', 'mixed', 'prioritizedReplies', 'deferredRequests', 'clockErrors', 'badResults')}
    for item in ('waits', 'batches', 'results', 'replies', 'durationBins'):
        totals[item] = [sum(items) for items in zip(*(row[item] for row in workers))]
    batches = totals['batches']
    events = sum(i * count for i, count in enumerate(batches))
    if not events or events != sum(totals['results']) or sum(batches) != sum(totals['durationBins']):
        raise ValueError(f'inconsistent tunnel counters in {log}')
    if totals['clockErrors'] or totals['badResults']:
        raise ValueError(f'diagnostic counters reported errors in {log}')
    return dict(workerCount=len(workers), otherPollers=len(pollers) - len(workers),
                workerEvents=[sum(row['results']) for row in workers],
                events=events, meanWidth=events / sum(batches),
                above24=sum(i * n for i, n in enumerate(batches) if i > 24),
                width8to24=sum(i * n for i, n in enumerate(batches) if 8 <= i <= 24), **totals)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=Path)
    parser.add_argument('out', type=Path)
    parser.add_argument('--layout', choices=LAYOUTS, default='balanced')
    args = parser.parse_args()
    proxy_cpus, origin_cpus, load_cpus = LAYOUTS[args.layout]
    out = args.out
    out.mkdir()
    metadata = dict(layout=args.layout, sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest(),
                    results=['wouldBlock', 'forwarded', 'partial', 'eof', 'error', 'large'],
                    durationBinsUsExclusive=[16, 32, 64, 128, 256, 512, 1024, None])
    (out / 'environment.json').write_text(json.dumps(metadata, indent=2))
    profiles = ['tcp256', 'tcp64', 'tcp-large', 'websocket64']
    with tempfile.TemporaryDirectory() as tmp, running(['bench_upstream'], origin_cpus, out / 'backend.log'):
        root = Path(tmp)
        configure(root)
        for turn in range(3):
            for profile in profiles[turn:] + profiles[:turn]:
                stem = f'{turn}-{profile}'
                log = out / (stem + '.log')
                with running([args.binary, '--config', root / 'gateway.acl'], proxy_cpus, log) as proxy:
                    wait_ready(proxy, out / (stem + '-ready.log'))
                    for label, duration in [('warmup', 1), ('trial', 5)]:
                        path = out / f'{stem}-{label}.json'
                        data, rc = scheduled_trial(proxy, profile, duration, None, path, load_cpus)
                        if rc or data['errors'] or not data['operations']:
                            raise RuntimeError(f'load error {rc} {data}')
                totals = aggregate(log)
                (out / f'{stem}-counts.json').write_text(json.dumps(totals, indent=2))
                print(stem, totals['events'], round(totals['meanWidth'], 2), totals['above24'],
                      totals['width8to24'], totals['results'], totals['durationBins'], flush=True)


if __name__ == '__main__':
    main()
