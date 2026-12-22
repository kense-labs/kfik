"""Validate all raw samples and require a strict same-round sweep for release."""
import itertools
import json
import math
import sys
from pathlib import Path
from statistics import median

from paired_protocols import PROFILES


def valid_sample(row):
    metrics = [row[k] for k in ('operations', 'operations_per_second', 'p50_latency_us', 'p99_latency_us', 'rss_kib')]
    if row['exit_code'] or row['errors'] or not all(math.isfinite(v) and v > 0 for v in metrics):
        return False
    if row['p50_latency_us'] > row['p99_latency_us'] or row.get('success_rate', 1) != 1:
        return False
    if row['profile'] == 'https-http3':
        if row.get('saturated', 0) or row['connections'] < 16 or row['duration'] <= 0:
            return False
        # JSON rounds the rate to 3 decimals and the measured time to 6.
        return math.isclose(row['operations'] / row['duration'], row['operations_per_second'],
                            abs_tol=.001, rel_tol=1e-6)
    return True


def sample_order(layout):
    if layout not in ('suite', 'adjacent'):
        raise ValueError(f'unrecognized trial order {layout}')
    for turn in range(3):
        rotated = PROFILES[turn:] + PROFILES[:turn]
        groups = [[name] for name in rotated] if layout == 'adjacent' else [rotated]
        for group in groups:
            for mode in ('kfik', 'traefik')[::1 if turn % 2 == 0 else -1]:
                for name in group:
                    for label in ('warmup', 'trial'):
                        yield turn, mode, name, label


def summarize(root):
    modes = ('kfik', 'traefik')
    expected = set(itertools.product(range(3), modes, PROFILES, ('warmup', 'trial')))
    # The earliest split runs predate the environment manifest and run
    # one complete rotated suite per proxy.
    manifest = root / 'environment.json'
    env = json.loads(manifest.read_bytes()) if manifest.exists() else {}
    if manifest.exists() and (env['smoke'] or env['seconds'] < 5 or env['warmup'] < 1
                              or env['profiles'] != PROFILES or not env['finished']
                              or env['traefik'].splitlines()[0].split()[-1] != '3.7.19'):
        raise ValueError('inconsistent matrix environment')
    order = iter(sample_order(env.get('order', 'suite')))
    samples = {}
    failed = []
    for line in (root / 'observations.jsonl').read_text().splitlines():
        row = json.loads(line)
        key = row['round'], row['mode'], row['profile'], row['label']
        if key not in expected:
            raise ValueError(f'duplicate or unexpected sample {key}')
        if key != next(order):
            raise ValueError(f'incorrect rotation at {key}')
        expected.remove(key)
        path = root / ('{}-{}-{}-{}.json'.format(*key))
        raw = json.loads(path.read_bytes())
        if raw != {k: v for k, v in row.items() if k not in ('round', 'mode', 'label', 'exit_code', 'rss_kib')}:
            raise ValueError(f'raw sample mismatch: {path}')
        duration = env.get('seconds', 5) if row['label'] == 'trial' else env.get('warmup', 1)
        if not valid_sample(row) or row['operations'] / row['operations_per_second'] < duration - .001:
            failed.append(path.name)
        samples[key] = row
    if expected:
        raise ValueError(f'{len(expected)} missing samples including {min(expected)}')
    profiles = {}
    for name in PROFILES:
        rows = {mode: [samples[i, mode, name, 'trial'] for i in range(3)] for mode in modes}
        wins = []
        for i, (a, b) in enumerate(zip(rows['kfik'], rows['traefik'])):
            if (all(valid_sample(r) for r in (a, b))
                    and a['operations_per_second'] > b['operations_per_second']
                    and a['p99_latency_us'] < b['p99_latency_us']):
                wins.append(i)
        profiles[name] = dict(winning_rounds=wins, medians={
            mode: {metric: median(row[metric] for row in rows[mode])
                   for metric in ('operations_per_second', 'p50_latency_us', 'p99_latency_us', 'rss_kib')}
            for mode in modes})
    wins = sum(len(profile['winning_rounds']) for profile in profiles.values())
    return dict(samples=len(samples), failed_samples=failed, dual_wins=wins,
                passed=not failed and wins == 39, profiles=profiles)


if __name__ == '__main__':
    result = summarize(Path(sys.argv[1]))
    print(json.dumps(result, indent=2, allow_nan=False))
    sys.exit(0 if result['passed'] else 1)
