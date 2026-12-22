"""Validate raw mixed-load windows, measured overlap, reloads and Linux resource samples."""
import json
import math
from pathlib import Path
from statistics import median
import sys

PROFILES = ['http1-small', 'https-http2', 'https-http3', 'openai-stream']


def read_log(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def window_interval(root, row, duration):
    profile = row['profile']
    name = f"{row['index']:03d}-{profile}.json"
    require(row['raw'] == name, f'bad window name {name}')
    raw = json.loads((root / name).read_bytes())
    require(raw == row['metrics'] and raw['profile'] == profile, f'wrong raw data for {name}')
    require(row['durationSeconds'] == duration, f'duration changed for {name}')
    require(row['exitCode'] == 0 and raw['errors'] == 0 and raw.get('success_rate', 1) == 1,
            f'failed request in {name}')
    for key in ('operations', 'operations_per_second', 'p50_latency_us', 'p99_latency_us'):
        require(math.isfinite(raw[key]) and raw[key] > 0, f'invalid {key} for {name}')
    require(raw['p99_latency_us'] >= raw['p50_latency_us'], f'invalid percentiles for {name}')
    if profile == 'https-http3':
        require(raw['saturated'] == 0 and raw['connections'] >= 16, f'bad HTTP/3 counters for {name}')
    measured = raw['operations'] / raw['operations_per_second']
    if 'duration' in raw:
        require(math.isclose(raw['duration'], measured, rel_tol=1e-5), f'inconsistent duration for {name}')
        measured = raw['duration']
    require(row['finished'] >= row['launched'] >= 0 and measured >= duration - .001,
            f'short or reversed measurement for {name}')
    require(measured <= row['finished'] - row['launched'] + .001, f'invalid elapsed time for {name}')
    # The active interval can start no later than finish minus measured time,
    # and end no earlier than launch plus measured time. Use their intersection.
    latest_start = max(row['launched'], row['finished'] - measured)
    earliest_end = min(row['finished'], row['launched'] + measured)
    require(earliest_end > latest_start, f'uncertain coverage for {name}')
    return latest_start, earliest_end


def resource_summary(samples, key):
    times = [s['elapsedSeconds'] / 60 for s in samples]
    values = [s[key] for s in samples]
    center = sum(times) / len(times)
    mean = sum(values) / len(values)
    slope = sum((t - center) * (v - mean) for t, v in zip(times, values)) / sum((t - center)**2 for t in times)
    quarter = max(1, len(values) // 4)
    return dict(min=min(values), max=max(values), median=median(values), slopePerMinute=slope,
                firstQuarterMedian=median(values[:quarter]), lastQuarterMedian=median(values[-quarter:]))


def summarize(root):
    env = json.loads((root / 'environment.json').read_bytes())
    count, period = env['windowCount'], env['launchPeriodSeconds']
    require(env['profiles'] == PROFILES and env['concurrencyPerProfile'] == 64, 'workload changed')
    require(env['exitCode'] == 0, 'gateway did not stop cleanly')
    require(count >= 4 and period >= 10, 'insufficient observations')
    require(env['pilot'] or (count >= 60 and period == 60), 'invalid long run')
    warm = read_log(root / 'warmup.jsonl')
    require(sorted(r['profile'] for r in warm) == sorted(PROFILES), 'warmup incomplete')
    for row in warm:
        window_interval(root / 'warmup', row, 8)
    rows = read_log(root / 'windows.jsonl')
    require(len(rows) == len(PROFILES) * count, 'incomplete mixed load')
    metrics = {}
    starts, ends = [], []
    for profile in PROFILES:
        group = sorted((r for r in rows if r['profile'] == profile), key=lambda r: r['index'])
        require([r['index'] for r in group] == list(range(count)), f'window mismatch for {profile}')
        times = [window_interval(root, row, period + env['overlapSeconds']) for row in group]
        overlaps = [prev[1] - cur[0] for prev, cur in zip(times, times[1:])]
        require(min(overlaps) >= 0, f'gap in {profile} load of {-min(overlaps):.6f}s')
        starts.append(times[0][0])
        ends.append(times[-1][1])
        duration = group[-1]['finished'] - group[0]['launched']
        ops = sum(r['metrics']['operations'] for r in group)
        metrics[profile] = dict(windows=count, operations=ops, errors=sum(r['metrics']['errors'] for r in group),
                                minOverlapSeconds=min(overlaps), wallRps=ops / duration,
                                medianWindowP50Us=median(r['metrics']['p50_latency_us'] for r in group),
                                medianWindowP99Us=median(r['metrics']['p99_latency_us'] for r in group),
                                worstWindowP99Us=max(r['metrics']['p99_latency_us'] for r in group))
    covered = min(ends) - max(starts)
    wall = max(r['finished'] for r in rows) - min(r['launched'] for r in rows)
    reloads = read_log(root / 'reloads.jsonl')
    require([r['revision'] for r in reloads] == list(range(1, 2 * count + 3)), 'missing reload')
    require([r['phase'] for r in reloads] == ['warmup'] + ['load'] * (2 * count) + ['cleanup'], 'wrong reload phases')
    for index, row in enumerate(reloads[1:-1]):
        when = row['elapsedSeconds'] - env['loadOffsetSeconds']
        require(max(starts) <= when <= min(ends), 'SIGHUP outside simultaneous load')
        expected = period / 4 + index * period / 2
        require(abs(when - expected) < period / 2, 'SIGHUP cadence lost')
    for row in reloads:
        tag = 'ab'[row['revision'] % 2]
        for protocol in ('1.1', '2', '3'):
            seen = [r for r in row['observations'] if r['protocol'] == protocol]
            require(seen and seen[-1]['result'] == f'{tag}:{protocol}:200', 'unconfirmed reload')
            require(all(r['code'] == 0 and r['result'] in (f'a:{protocol}:200', f'b:{protocol}:200')
                        for r in seen), 'failed probe')
    processes = read_log(root / 'process.jsonl')
    require(all(a['elapsedSeconds'] < b['elapsedSeconds'] for a, b in zip(processes, processes[1:])),
            'process timeline out of order')
    before, = [r for r in processes if r['phase'] == 'before']
    after, = [r for r in processes if r['phase'] == 'after']
    loaded = [r for r in processes if r['phase'] == 'load']
    require(len(loaded) >= count * period // env['samplePeriodSeconds'], 'too few resource samples')
    require(all(s['VmRSS'] > 0 and s['fdCount'] == sum(s['fdTypes'].values()) > 0 for s in processes),
            'invalid process sample')
    intervals = [b['elapsedSeconds'] - a['elapsedSeconds'] for a, b in zip(loaded, loaded[1:])]
    require(min(intervals) > 0, 'nonmonotonic samples')
    resources = {key: resource_summary(loaded, key) for key in ('VmRSS', 'RssAnon', 'fdCount', 'Threads')}
    for key in resources:
        resources[key].update(before=before[key], after=after[key], idleChange=after[key] - before[key])
    operations = sum(row['operations'] for row in metrics.values())
    checks = after['fdCount'] <= before['fdCount'] and after['Threads'] <= before['Threads']
    return dict(pilot=env['pilot'], checksPassed=checks, longLoadPassed=checks and not env['pilot'] and covered >= 3600,
                simultaneousCoverageSeconds=covered, elapsedSeconds=wall, operations=operations,
                wallRps=operations / wall, errors=sum(row['errors'] for row in metrics.values()),
                profiles=metrics, reloadsDuringLoad=2 * count, maxReloadMs=max(r['durationMs'] for r in reloads[1:-1]),
                sampleCount=len(loaded), maxSampleGapSeconds=max(intervals), resources=resources,
                memoryNote='RSS and RssAnon are in KiB. Drift alone cannot establish leak freedom.')


if __name__ == '__main__':
    result = summarize(Path(sys.argv[1]))
    print(json.dumps(result, indent=2, allow_nan=False))
    raise SystemExit(0 if result['longLoadPassed'] else 1)
