"""Run an alternating comparison of two local kfik builds under a selected workload."""
import argparse
import hashlib
import json
import os
from datetime import datetime, timezone
from statistics import median
from pathlib import Path
import tempfile

from paired_protocols import LAYOUTS, PROFILES, configure, running, scheduled_trial, wait_ready


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('before', type=Path)
    parser.add_argument('after', type=Path)
    parser.add_argument('h3', type=Path)
    parser.add_argument('out', type=Path)
    parser.add_argument('profiles', nargs='+', choices=PROFILES)
    parser.add_argument('--layout', choices=LAYOUTS, default='split')
    parser.add_argument('--seconds', type=int, default=5)
    args = parser.parse_args()
    if args.seconds < 5 or len(set(args.profiles)) != len(args.profiles):
        parser.error('use distinct profiles and at least five seconds per measurement')
    proxy_cpus, origin_cpus, load_cpus = LAYOUTS[args.layout]
    for key in ('GOMAXPROCS', 'TOKIO_WORKER_THREADS'):
        os.environ.pop(key, None)
    out = args.out
    out.mkdir()
    hashes = {str(b): hashlib.sha256(b.read_bytes()).hexdigest() for b in (args.before, args.after, args.h3)}
    (out / 'hashes.json').write_text(json.dumps(hashes, indent=2))
    failed = False
    samples = {}
    metadata = dict(layout=args.layout, profiles=args.profiles, seconds=args.seconds, warmup=1,
                    proxy=proxy_cpus, origin=origin_cpus, client=load_cpus,
                    started=datetime.now(timezone.utc).isoformat())
    (out / 'environment.json').write_text(json.dumps(metadata, indent=2))
    with tempfile.TemporaryDirectory() as tmp, running(['bench_upstream'], origin_cpus, out / 'backend.log'):
        root = Path(tmp)
        configure(root)
        for turn in range(3):
            for variant in ['before', 'after'][::1 if turn % 2 == 0 else -1]:
                stem = f'{turn}-{variant}'
                binary = getattr(args, variant)
                with running([binary, '--config', root / 'gateway.acl'], proxy_cpus, out / f'{stem}.log') as proxy:
                    wait_ready(proxy, out / f'{stem}-ready.log')
                    for name in args.profiles:
                        for label, duration in [('warmup', 1), ('trial', args.seconds)]:
                            path = out / f'{stem}-{name}-{label}.json'
                            data, rc = scheduled_trial(proxy, name, duration, args.h3, path, load_cpus)
                            valid = not (rc or data['errors'] or not data['operations'] or data.get('saturated'))
                            failed |= not valid
                            if label == 'trial':
                                samples[name, variant, turn] = dict(data, valid=valid)
                            print(path.name, rc, data['errors'], data['operations_per_second'],
                                  data['p99_latency_us'], flush=True)
    metadata.update(finished=datetime.now(timezone.utc).isoformat(), failed=failed)
    (out / 'environment.json').write_text(json.dumps(metadata, indent=2))
    results = {}
    for profile in args.profiles:
        a, b = [[samples[profile, variant, turn] for turn in range(3)] for variant in ('before', 'after')]
        wins = [turn for turn, (left, right) in enumerate(zip(a, b))
                if left['valid'] and right['valid']
                and left['operations_per_second'] < right['operations_per_second']
                and left['p99_latency_us'] > right['p99_latency_us']]
        metrics = ('operations_per_second', 'p50_latency_us', 'p99_latency_us')
        results[profile] = dict(winning_rounds=wins, medians={
            label: {key: median(r[key] for r in rows) for key in metrics}
            for label, rows in [('before', a), ('after', b)]})
    (out / 'summary.json').write_text(json.dumps(results, indent=2, allow_nan=False))
    raise SystemExit(int(failed))


if __name__ == '__main__':
    main()
