"""Collect diagnostic counts separately from the uninstrumented paired runs."""
import argparse
import json
import tempfile
import time
from pathlib import Path

from paired_protocols import configure, running, trial, wait_ready


def snapshot(pid):
    root = Path('/proc') / str(pid)
    ticks = (root / 'stat').read_text().split()
    io = {k: int(v) for k, v in (line.split(':') for line in (root / 'io').read_text().splitlines())}
    return dict(user_ticks=int(ticks[13]), kernel_ticks=int(ticks[14]), **io)


def require_valid(name, data, rc):
    if rc or data['errors'] or data['operations'] <= 0:
        raise RuntimeError(f"{name} invalid trial: exit={rc} errors={data['errors']} operations={data['operations']}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    parser.add_argument('h3')
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    out = args.output
    out.mkdir()
    with tempfile.TemporaryDirectory() as td, running(['bench_upstream'], '4-5', out / 'backend.log'):
        root = Path(td)
        configure(root)
        for name in ('http1-small', 'https-http2', 'grpc-unary', 'openai-stream', 'https-http3', 'tcp256'):
            with running([args.binary, '--config', root / 'gateway.acl'], '0-3', out / f'{name}.log') as proxy:
                wait_ready(proxy, out / f'{name}-ready.log')
                before = snapshot(proxy.pid)
                data, rc = trial(name, 3, args.h3, out / f'{name}.json')
                after = snapshot(proxy.pid)
                counts = {key: after[key] - value for key, value in before.items()}
                counts.update(operations=data['operations'], errors=data['errors'], exit_code=rc)
                (out / f'{name}-counts.json').write_text(json.dumps(counts, indent=2))
                print(name, counts, flush=True)
                require_valid(name, data, rc)
            command = ['strace', '-D', '-f', '-c', '-o', out / f'{name}.txt',
                       args.binary, '--config', root / 'gateway.acl']
            with running(command, '0-3', out / f'{name}-trace.log') as proxy:
                wait_ready(proxy, out / f'{name}-trace-ready.log')
                data, rc = trial(name, 3, args.h3, out / f'{name}-traced.json')
                require_valid(f'{name}-traced', data, rc)
            for _ in range(50):
                if 'total' in (out / f'{name}.txt').read_text():
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError('missing syscall summary')


if __name__ == '__main__':
    main()
