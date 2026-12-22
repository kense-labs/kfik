"""Interpret Linux schedstat snapshots without discarding any trial for host load."""
import argparse
import json
from pathlib import Path
from statistics import median

from paired_summary import summarize


def changes(before, after):
    if len(before) != len(after):
        raise ValueError('counter length changed')
    return [b - a for a, b in zip(before, after)]


def read_schedule(path):
    record = json.loads(path.read_bytes())
    start, finish = record['start'], record['finish']
    elapsed = finish['timeNs'] - start['timeNs']
    if elapsed <= 0:
        raise ValueError(f'nonpositive interval in {path}')
    common = start['tasks'].keys() & finish['tasks'].keys()
    threads = []
    for tid in sorted(common):
        run, wait, slices = changes(start['tasks'][tid], finish['tasks'][tid])
        if min(run, wait, slices) < 0:
            raise ValueError(f'nonmonotonic schedstat in {path} for {tid}')
        threads.append(dict(tid=int(tid), runMs=run / 1e6, runnableMs=wait / 1e6, slices=slices))
    cores = {}
    for cpu, ticks in start['cpuTicks'].items():
        delta = changes(ticks, finish['cpuTicks'][cpu])
        if len(delta) != 8 or sum(delta) <= 0:
            raise ValueError(f'invalid CPU ticks in {path}')
        # iowait can decrease in /proc/stat. Report the observed counters unchanged.
        cores[cpu] = dict(ticks=delta, idleFraction=delta[3] / sum(delta),
                          stealFraction=delta[7] / sum(delta))
    threads.sort(key=lambda t: -t['runMs'])
    return dict(elapsedMs=elapsed / 1e6, commonThreads=len(common),
                goneThreads=len(start['tasks']) - len(common),
                newThreads=len(finish['tasks']) - len(common),
                cpuMs=sum(t['runMs'] for t in threads),
                runnableMs=sum(t['runnableMs'] for t in threads),
                slices=sum(t['slices'] for t in threads),
                busiestThreads=threads[:4], cores=cores)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('matrix', type=Path)
    args = parser.parse_args()
    report = summarize(args.matrix)
    output = {}
    for profile in report['profiles']:
        output[profile] = {}
        for mode in ('kfik', 'traefik'):
            rows = [read_schedule(args.matrix / f'{turn}-{mode}-{profile}-trial.sched.json')
                    for turn in range(3)]
            metrics = ('cpuMs', 'runnableMs', 'slices', 'elapsedMs')
            output[profile][mode] = dict(trials=rows, medians={
                key: median(row[key] for row in rows) for key in metrics})
    print(json.dumps(output, indent=2, allow_nan=False))


if __name__ == '__main__':
    main()
