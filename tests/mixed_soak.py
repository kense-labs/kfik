"""Continuous four-protocol load on a local Linux gateway, including observed reloads."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import threading
import time

from paired_protocols import LAYOUTS, configure, running, trial, wait_ready
from soak_summary import PROFILES, summarize


def utc():
    return datetime.now(timezone.utc).isoformat()


def save(path, data):
    path.write_text(json.dumps(data, indent=2, allow_nan=False) + '\n')


def record(path, data):
    with path.open('a') as out:
        print(json.dumps(data, allow_nan=False), file=out, flush=True)


def process_sample(proc, phase, start):
    if proc.poll() is not None:
        raise RuntimeError(f'gateway exited with status {proc.returncode}')
    root = Path('/proc') / str(proc.pid)
    status = dict(line.split(':', 1) for line in (root / 'status').read_text().splitlines())
    fds = Counter()
    for fd in (root / 'fd').iterdir():
        try:
            name = os.readlink(fd)
        except FileNotFoundError:
            continue
        fds[name.split(':', 1)[0] if ':' in name and not name.startswith('/') else 'file'] += 1
    udp = [line.split()[1:] for line in Path('/proc/net/snmp').read_text().splitlines() if line.startswith('Udp:')]
    sample = dict(phase=phase, utc=utc(), elapsedSeconds=time.monotonic() - start, fdCount=sum(fds.values()),
                  fdTypes=dict(fds), udp=dict(zip(udp[0], map(int, udp[1]))))
    for key in ('VmRSS', 'RssAnon', 'VmHWM', 'VmData', 'Threads'):
        sample[key] = int(status[key].split()[0])
    return sample


@contextmanager
def marker(tag):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            assert self.path == '/soak-revision'
            self.send_response(200)
            self.send_header('Content-Length', str(len(tag)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(tag.encode())

    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def install(config, base, ports, revision):
    port = ports[revision % 2]
    path = config.with_suffix('.new')
    path.write_text(base + f'''
services "soak_marker" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:{port}" }}] }} }}
routers "soak_marker" {{
  rule = "PathPrefix(`/soak-revision`)"
  service = "soak_marker"
  entrypoints = ["plain","secure"]
}}
''')
    os.replace(path, config)


def reload_and_check(proc, base, config, ports, revision, start, phase):
    began = time.monotonic()
    observations = []
    install(config, base, ports, revision)
    proc.send_signal(signal.SIGHUP)
    for flag, version, endpoint in (
            ('--http1.1', '1.1', 'http://127.0.0.1:18081'),
            ('--http2', '2', 'https://127.0.0.1:18443'),
            ('--http3-only', '3', 'https://127.0.0.1:18443')):
        while True:
            check = subprocess.run(['curl', '--noproxy', '*', '-ksS', '--max-time', '4', flag,
                                    '-w', ':%{http_version}:%{http_code}', endpoint + '/soak-revision'],
                                   capture_output=True, text=True, timeout=6)
            response = check.stdout
            observations.append(dict(protocol=version, result=response, code=check.returncode,
                                     afterMs=(time.monotonic() - began) * 1000))
            if check.returncode or response not in (f'a:{version}:200', f'b:{version}:200'):
                raise RuntimeError(f'reload {revision} failed on {flag}: {observations[-1]} {check.stderr}')
            if response == f'{"ab"[revision % 2]}:{version}:200':
                break
            if time.monotonic() - began > 12:
                raise TimeoutError(f'old revision still serving on {flag} after reload {revision}')
            time.sleep(.05)
    return dict(phase=phase, revision=revision, elapsedSeconds=began - start, observations=observations,
                durationMs=(time.monotonic() - began) * 1000)


def run_window(index, profile, duration, client, cpus, root, start):
    path = root / f'{index:03d}-{profile}.json'
    launched = time.monotonic()
    data, rc = trial(profile, duration, client, path, cpus)
    return dict(index=index, profile=profile, exitCode=rc, launched=launched - start,
                finished=time.monotonic() - start, durationSeconds=duration, raw=path.name, metrics=data)


def run_load(proc, base, config, ports, revision, root, client, cpus, count, period, pilot, process_start, start):
    interval = 2 if pilot else 5
    pending = {}
    next_sample = next_launch = 0
    next_reload = period / 4
    index = 0
    with ThreadPoolExecutor(max_workers=12) as executor:
        while pending or index < count:
            elapsed = time.monotonic() - start
            if elapsed >= next_launch and index < count:
                for profile in PROFILES:
                    task = executor.submit(run_window, index, profile, period + (3 if pilot else 6), client, cpus, root, start)
                    pending[task] = 'windows'
                index += 1
                next_launch += period
            if elapsed >= next_reload and next_reload < period * count:
                if any(name == 'reloads' and not task.done() for task, name in pending.items()):
                    raise RuntimeError('previous SIGHUP has not been acknowledged')
                revision += 1
                task = executor.submit(reload_and_check, proc, base, config, ports, revision, process_start, 'load')
                pending[task] = 'reloads'
                next_reload += period / 2
            if elapsed >= next_sample:
                sample = process_sample(proc, 'load', process_start)
                record(root / 'process.jsonl', sample)
                next_sample += interval
            for task in list(pending):
                if not task.done():
                    continue
                target = pending.pop(task)
                result = task.result()
                record(root / (target + '.jsonl'), result)
                if target == 'windows':
                    data = result['metrics']
                    print(result['index'], result['profile'], data['operations'], data['errors'],
                          round(data['operations_per_second']), data['p50_latency_us'], data['p99_latency_us'],
                          sample['VmRSS'], sample['fdCount'], flush=True)
                    if result['exitCode'] or data['errors'] or not data['operations'] or data.get('saturated'):
                        raise RuntimeError(f"failed client window {result['raw']}")
            time.sleep(.05)
    return revision


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=Path)
    parser.add_argument('h3', type=Path)
    parser.add_argument('out', type=Path)
    parser.add_argument('--pilot', action='store_true', help='short rehearsal, ineligible as long-soak evidence')
    parser.add_argument('--minutes', type=int, default=60)
    args = parser.parse_args()
    if args.minutes < 60:
        parser.error('the long run must last at least 60 minutes')
    root = args.out.resolve()
    root.mkdir()
    (root / 'warmup').mkdir()
    client, binary = args.h3.resolve(), args.binary.resolve()
    proxy_cpus, origin_cpus, load_cpus = LAYOUTS['balanced']
    count, period = (4, 10) if args.pilot else (args.minutes, 60)
    binaries = [binary, client, Path(shutil.which('bench_load')), Path(shutil.which('bench_upstream'))]
    hashes = {str(b): hashlib.sha256(b.read_bytes()).hexdigest() for b in binaries}
    env = dict(started=utc(), pilot=args.pilot, kernel=list(os.uname()), profiles=PROFILES,
               concurrencyPerProfile=64, windowCount=count, launchPeriodSeconds=period, overlapSeconds=3 if args.pilot else 6,
               samplePeriodSeconds=2 if args.pilot else 5, reloadPeriodSeconds=period / 2,
               proxy=proxy_cpus, origin=origin_cpus, clients=load_cpus, sha256=hashes)
    save(root / 'environment.json', env)
    for module in ('mixed_soak.py', 'paired_protocols.py', 'soak_summary.py'):
        shutil.copy(Path(__file__).with_name(module), root / module)
    with ExitStack() as stack:
        temp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        ports = [stack.enter_context(marker(label)) for label in ('a', 'b')]
        configure(temp)
        config = temp / 'gateway.acl'
        base = config.read_text()
        install(config, base, ports, 0)
        shutil.copy(config, root / 'initial.acl')
        stack.enter_context(running(['bench_upstream'], origin_cpus, root / 'origin.log'))
        proc = stack.enter_context(running([binary, '--config', config], proxy_cpus, root / 'gateway.log'))
        process_start = time.monotonic()

        def sample(phase):
            record(root / 'process.jsonl', process_sample(proc, phase, process_start))

        sample('cold')
        wait_ready(proc, root / 'ready.log')
        with ThreadPoolExecutor(max_workers=4) as executor:
            warm = [executor.submit(run_window, 0, name, 8, client, load_cpus, root / 'warmup', process_start)
                    for name in PROFILES]
            for task in warm:
                result = task.result()
                record(root / 'warmup.jsonl', result)
                if result['exitCode'] or result['metrics']['errors'] or not result['metrics']['operations']:
                    raise RuntimeError(f"failed warmup {result['profile']}")
        record(root / 'reloads.jsonl', reload_and_check(proc, base, config, ports, 1, process_start, 'warmup'))
        for _ in range(7):
            time.sleep(5)
            sample('settling')
        sample('before')
        start = time.monotonic()
        env.update(loadStarted=utc(), pid=proc.pid, loadOffsetSeconds=start - process_start)
        save(root / 'environment.json', env)
        revision = run_load(proc, base, config, ports, 1, root, client, load_cpus, count, period, args.pilot,
                            process_start, start)
        env.update(loadEnded=utc())
        sample('end')
        for _ in range(7):
            time.sleep(5)
            sample('draining')
        record(root / 'reloads.jsonl', reload_and_check(proc, base, config, ports, revision + 1, process_start, 'cleanup'))
        for _ in range(7):
            time.sleep(5)
            sample('settlingAfter')
        sample('after')
    env.update(finished=utc(), exitCode=proc.returncode)
    save(root / 'environment.json', env)
    report = summarize(root)
    save(root / 'summary.json', report)
    print(json.dumps(report, indent=2))
    raise SystemExit(0 if report['checksPassed'] and (args.pilot or report['longLoadPassed']) else 1)


if __name__ == '__main__':
    main()
