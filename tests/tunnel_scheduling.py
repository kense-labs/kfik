"""Compare inherited and worker-specific CPU masks on the same TCP binary."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import tempfile
import threading
import time

from paired_protocols import configure, running, trial, wait_ready


def threads(pid):
    result = {}
    for task in Path(f'/proc/{pid}/task').iterdir():
        try:
            cpu, wait, count = map(int, (task / 'schedstat').read_text().split())
            result[int(task.name)] = (cpu, wait, count, sorted(os.sched_getaffinity(int(task.name))))
        except (FileNotFoundError, ProcessLookupError):
            continue
    return result


def sample(pid, policy, stop, samples):
    while not stop.wait(.2):
        snapshot = threads(pid)
        changes = []
        if policy != "default":
            for tid, (_, _, _, mask) in snapshot.items():
                if len(mask) == 1 and mask[0] in range(4):
                    try:
                        mask = range(mask[0] % 2, 4, 2) if policy == "parity" else range(4)
                        os.sched_setaffinity(tid, mask)
                        if os.sched_getaffinity(tid) != set(mask):
                            raise RuntimeError(f'CPU mask for thread {tid} was not applied')
                        changes.append(tid)
                    except ProcessLookupError:
                        pass
        samples.append(dict(time=time.monotonic(), threads=snapshot, changed=changes))


def measure(pid, name, out, policy):
    warmup, warm_rc = trial('tcp256', 1, None, out / f'{name}-warmup.json')
    before = threads(pid)
    samples = []
    stop = threading.Event()
    invalid = None
    with ThreadPoolExecutor(max_workers=1) as pool:
        observer = pool.submit(sample, pid, policy, stop, samples)
        try:
            result, rc = trial('tcp256', 5, None, out / f'{name}.json')
        finally:
            stop.set()
        try:
            observer.result()
        except Exception as exc:
            invalid = f'{type(exc).__name__}: {exc}'
    if invalid is None:
        if not any(row['threads'] for row in samples):
            invalid = 'no thread samples'
        elif policy != 'default' and not any(row['changed'] for row in samples):
            invalid = f'{policy} changed no CPU masks'
    if invalid:
        print(name, invalid, flush=True)
    after = threads(pid)
    deltas = []
    for tid in before.keys() & after.keys():
        cpu, wait, switches = [after[tid][i] - before[tid][i] for i in range(3)]
        if cpu > 10000000:
            deltas.append(dict(tid=tid, cpuMs=cpu / 1e6, waitMs=wait / 1e6, switches=switches,
                               masks=sorted({tuple(row['threads'][tid][3]) for row in samples if tid in row['threads']})))
    deltas.sort(key=lambda item: -item['cpuMs'])
    (out / f'{name}-threads.json').write_text(json.dumps(dict(deltas=deltas, samples=samples, invalid=invalid)))
    print(name, rc, result['errors'], round(result['operations_per_second']), round(result['p99_latency_us']),
          [(d['tid'], round(d['cpuMs']), round(d['waitMs']), d['masks']) for d in deltas[:5]], flush=True)
    return bool(invalid or warm_rc or rc or warmup['errors'] or result['errors'] or not warmup['operations'] or not result['operations'])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    out = args.output
    out.mkdir()
    with tempfile.TemporaryDirectory() as tmp, running(['bench_upstream'], '4-5', out / 'backend.log'):
        root = Path(tmp)
        configure(root)
        variants = ['default', 'parity', 'floating']
        failed = False
        for turn in range(3):
            for variant in variants[turn:] + variants[:turn]:
                name = f'{turn}-{variant}'
                with running([args.binary, '--config', root / 'gateway.acl'], '0-3', out / f'{name}.log') as proxy:
                    wait_ready(proxy, out / f'{name}-ready.log')
                    failed |= measure(proxy.pid, name, out, variant)
    raise SystemExit(int(failed))


if __name__ == '__main__':
    main()
