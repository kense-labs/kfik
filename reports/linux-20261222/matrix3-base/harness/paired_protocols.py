"""Linux paired benchmark using the kfik-klang-bench image and tests/http3_load.c."""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime, timezone

PROFILES = "http1-small https-http1 https-http2 https-http3 grpc-unary sse-finite openai-json openai-stream websocket64 udp64 tcp64 tcp-large tcp256".split()
LAYOUTS = {
    'split': ('0-3', '4-5', '6-7'),
    'balanced': ('0-3', '4-7', '8-11'),
}
PORTS = dict(plain=18081, secure=18443, tcp=19081, udp=19082)
ORIGINS = dict(web=18080, grpc=18090, tcp=18091, udp=18092, ws=18093)


def configure(root):
    cert, key = root / 'cert.pem', root / 'key.pem'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
                    '-out', cert, '-keyout', key], stderr=subprocess.DEVNULL, check=True)
    acl = ['mode { kind = "standalone" }']
    static = {'entryPoints': {}, 'providers': {'file': {'filename': str(root / 'routes.yml')}}}
    routes = {'tls': {'certificates': [{'certFile': str(cert), 'keyFile': str(key)}]}}
    for name, port in PORTS.items():
        addr = f'127.0.0.1:{port}'
        entry = {'address': addr + ('/udp' if name == 'udp' else '')}
        static['entryPoints'][name] = entry
        extra = ''
        if name == 'secure':
            entry['http3'] = {}
            extra = f'http3 = true tls {{ cert_file = "{cert}" key_file = "{key}" }}'
        elif name in ('tcp', 'udp'):
            extra = f'protocol = "{name}" {name}_service = "{name}"'
        acl.append(f'entrypoints "{name}" {{ address = "{addr}" {extra} }}')
    for name, port in ORIGINS.items():
        addr = f'127.0.0.1:{port}'
        proto = name if name in ('tcp', 'udp') else 'http'
        group = routes.setdefault(proto, {'routers': {}, 'services': {}})
        url = ('h2c' if name == 'grpc' else proto) + '://' + addr
        acl.append(f'services "{name}" {{ load_balancer {{ servers = [{{ url = "{url}" }}] }} }}')
        server = {'url': url} if proto == 'http' else {'address': addr}
        group['services'][name] = {'loadBalancer': {'servers': [server]}}
        if proto != 'http':
            router = {'entryPoints': [name], 'service': name}
            if proto == 'tcp':
                router['rule'] = 'HostSNI(`*`)'
            group['routers'][name] = router
            continue
        path = {'ws': '/socket', 'grpc': '/grpc.echo.Echo/', 'web': '/'}[name]
        rule = f'PathPrefix(`{path}`)'
        for ep in ('plain', 'secure'):
            router = {'entryPoints': [ep], 'service': name, 'rule': rule}
            if ep == 'secure':
                router['tls'] = {}
            group['routers'][name + ep] = router
            acl.append(f'routers "{name}{ep}" {{ rule = "{rule}" service = "{name}" entrypoints = ["{ep}"] }}')
    (root / 'gateway.acl').write_text('\n'.join(acl) + '\n')
    (root / 'static.yml').write_text(json.dumps(static))
    (root / 'routes.yml').write_text(json.dumps(routes))


@contextmanager
def running(cmd, cpus, log):
    with log.open('w') as stream:
        proc = subprocess.Popen(['taskset', '-c', cpus, *cmd], stdout=stream, stderr=stream)
        try:
            time.sleep(1)
            if proc.poll() is not None:
                raise RuntimeError(log.read_text()[-1500:])
            yield proc
            if proc.poll() is not None:
                raise RuntimeError(f'{cmd} exited {proc.returncode}')
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(15)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                    raise


def wait_ready(proxy, log):
    deadline = time.monotonic() + 30
    with log.open('w') as stream:
        for protocol, url in (
            ('--http1.1', 'http://127.0.0.1:18081/benchmark'),
            ('--http1.1', 'https://127.0.0.1:18443/benchmark'),
            ('--http2', 'https://127.0.0.1:18443/benchmark'),
            ('--http3-only', 'https://127.0.0.1:18443/benchmark'),
        ):
            expected = {'--http1.1': b'1.1', '--http2': b'2', '--http3-only': b'3'}[protocol]
            while proxy.poll() is None and time.monotonic() < deadline:
                response = subprocess.run(['curl', '-fsSk', '--max-time', '3', protocol,
                                           '-w', '%{http_version}:%{http_code}', url], capture_output=True)
                print(protocol, url, response.returncode, response.stdout, response.stderr, file=stream, flush=True)
                if response.returncode == 0 and response.stdout == b'ok' + expected + b':200':
                    break
                time.sleep(0.2)
            else:
                raise RuntimeError(f'{protocol} readiness failed, see {log}')


def scheduler_snapshot(pid):
    tasks = {}
    for task in Path(f'/proc/{pid}/task').iterdir():
        try:
            tasks[task.name] = list(map(int, (task / 'schedstat').read_text().split()))
        except (ProcessLookupError, FileNotFoundError):
            continue
    cpus = {}
    for line in Path('/proc/stat').read_text().splitlines():
        fields = line.split()
        if fields and fields[0] in ('cpu0', 'cpu1', 'cpu2', 'cpu3'):
            cpus[fields[0]] = list(map(int, fields[1:9]))
    return dict(timeNs=time.monotonic_ns(), tasks=tasks, cpuTicks=cpus,
                load=Path('/proc/loadavg').read_text().split()[:3])


def scheduled_trial(proxy, profile, duration, h3, output, load_cpus='6-7'):
    start = scheduler_snapshot(proxy.pid)
    try:
        return trial(profile, duration, h3, output, load_cpus)
    finally:
        finish = scheduler_snapshot(proxy.pid)
        output.with_suffix('.sched.json').write_text(json.dumps(dict(start=start, finish=finish)))


def trial(profile, duration, h3, output, load_cpus='6-7'):
    count = {'tcp-large': 8, 'tcp256': 256}.get(profile, 64)
    payload = 262144 if profile == 'tcp-large' else 32
    cmd = [h3, str(duration)] if profile == 'https-http3' else [
        'bench_load', '-profile', profile, '-connections', str(count),
        '-payload', str(payload), '-duration', str(duration), '-output', str(output)]
    result = subprocess.run(['taskset', '-c', load_cpus, *cmd], capture_output=True, timeout=duration + 30)
    if result.stderr:
        output.with_suffix('.stderr').write_bytes(result.stderr)
    if profile == 'https-http3':
        output.write_bytes(result.stdout)
    data = json.loads(output.read_bytes())
    if data['profile'] != profile:
        raise ValueError(data)
    return data, result.returncode


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    parser.add_argument('h3')
    parser.add_argument('output', type=Path)
    parser.add_argument('--smoke', action='store_true')
    parser.add_argument('--layout', choices=LAYOUTS, default='split')
    parser.add_argument('--order', choices=('suite', 'adjacent'), default='suite')
    parser.add_argument('--seconds', type=int, default=5)
    args = parser.parse_args()
    if args.seconds < 5:
        parser.error('measurements must last at least five seconds')
    proxy_cpus, origin_cpus, load_cpus = LAYOUTS[args.layout]
    expected_cpus = set(range(12 if args.layout == 'balanced' else 8))
    if not expected_cpus.issubset(os.sched_getaffinity(0)):
        parser.error(f'{args.layout} requires CPUs {sorted(expected_cpus)}')
    for key in ('GOMAXPROCS', 'TOKIO_WORKER_THREADS'):
        os.environ.pop(key, None)
    out = args.output
    out.mkdir()
    binaries = [args.binary, args.h3, 'traefik', 'bench_load', 'bench_upstream']
    hashes = {b: hashlib.sha256(Path(shutil.which(b)).read_bytes()).hexdigest() for b in binaries}
    hashes['paired_protocols.py'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    (out / 'hashes.json').write_text(json.dumps(hashes, indent=2))
    version = subprocess.check_output(['traefik', 'version'], text=True)
    if version.splitlines()[0].split()[-1] != '3.7.19':
        raise RuntimeError(f'unexpected Traefik version: {version}')
    metadata = dict(started=datetime.now(timezone.utc).isoformat(), kernel=list(os.uname()), traefik=version,
                    order=args.order, layout=args.layout, proxy=proxy_cpus, origin=origin_cpus, client=load_cpus,
                    seconds=args.seconds, warmup=1, smoke=args.smoke, profiles=PROFILES)
    (out / 'environment.json').write_text(json.dumps(metadata, indent=2))
    failures = 0
    with tempfile.TemporaryDirectory() as td, running(['bench_upstream'], origin_cpus, out / 'backend.log'):
        root = Path(td)
        configure(root)
        for file in ('gateway.acl', 'static.yml', 'routes.yml'):
            shutil.copy(root / file, out)
        commands = {'kfik': [args.binary, '--config', root / 'gateway.acl'],
                    'traefik': ['traefik', '--configFile=' + str(root / 'static.yml')]}
        for turn in range(1 if args.smoke else 3):
            rotated = PROFILES[turn:] + PROFILES[:turn]
            groups = [[profile] for profile in rotated] if args.order == 'adjacent' else [rotated]
            for group in groups:
                for mode in list(commands)[::1 if turn % 2 == 0 else -1]:
                    stem = f'{turn}-{mode}'
                    log_name = stem + ('-' + group[0] if args.order == 'adjacent' else '')
                    with running(commands[mode], proxy_cpus, out / f'{log_name}.log') as proxy:
                        wait_ready(proxy, out / f'{log_name}-ready.log')
                        for profile in group:
                            periods = [('smoke', 1)] if args.smoke else [('warmup', 1), ('trial', args.seconds)]
                            for label, duration in periods:
                                target = out / f'{stem}-{profile}-{label}.json'
                                data, rc = scheduled_trial(proxy, profile, duration, args.h3, target, load_cpus)
                                status = Path(f'/proc/{proxy.pid}/status').read_text()
                                rss = int(status.split('VmRSS:')[1].split()[0])
                                row = dict(data, mode=mode, round=turn, label=label, rss_kib=rss, exit_code=rc)
                                with (out / 'observations.jsonl').open('a') as stream:
                                    print(json.dumps(row), file=stream)
                                print(target.name, data['operations'], data['errors'], data['p99_latency_us'], rc, flush=True)
                                failures += bool(rc or data['errors'] or not data['operations'])
    metadata.update(finished=datetime.now(timezone.utc).isoformat(), failures=failures)
    (out / 'environment.json').write_text(json.dumps(metadata, indent=2))
    raise SystemExit(bool(failures))


if __name__ == '__main__':
    main()
