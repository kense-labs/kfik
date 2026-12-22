"""Measure idle polling with the QUIC listener off, on and holding one connection."""
import argparse
from pathlib import Path
import tempfile
import time

from paired_protocols import configure, running
from quic_client import QuicClient


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary')
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    args.output.mkdir()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        configure(root)
        config = root / 'gateway.acl'
        original = config.read_text()
        for mode in ('off', 'empty', 'connected'):
            config.write_text(original.replace('http3 = true', 'http3 = false') if mode == 'off' else original)
            path = args.output / mode
            command = ['strace', '-D', '-f', '-c', '-e', 'trace=recvmmsg,sendmmsg,ppoll,poll',
                       '-o', path.with_suffix('.txt'), args.binary, '--config', config]
            with running(command, '0-3', path.with_suffix('.log')):
                if mode == 'connected':
                    with QuicClient(18443) as client:
                        client.open(b'\x00\x04\x00', uni=True)
                        client.read_until(client.request(b'/healthz'), b'\x01')
                        time.sleep(5)
                else:
                    time.sleep(5)
            time.sleep(.3)
            print(mode, path.with_suffix('.txt').read_text(), flush=True)


if __name__ == '__main__':
    main()
