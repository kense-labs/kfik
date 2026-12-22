"""Compare UDP syscall counts with identical, byte-checked loopback traffic."""
import argparse
from contextlib import ExitStack
import hashlib
import json
from pathlib import Path
import socket
import tempfile
import time

from listener_reload import free_port
from paired_protocols import running
from udp_sessions import datagram_socket, listener_config


def exercise(stack, upstream, address):
    clients = [datagram_socket(stack) for _ in range(64)]
    upstream.settimeout(5)
    for client in clients:
        client.settimeout(5)
    remotes = []
    for turn in range(128):
        payloads = [(turn * 64 + i).to_bytes(4, 'big') * 8 for i in range(64)]
        for client, payload in zip(clients, payloads):
            client.sendto(payload, address)
        current = {}
        for _ in clients:
            packet, remote = upstream.recvfrom(65535)
            assert packet not in current, (turn, packet)
            current[packet] = remote
        assert len(set(current.values())) == len(clients)
        if not remotes:
            remotes = [current[payload] for payload in payloads]
        assert [current[payload] for payload in payloads] == remotes
        # Consecutive replies to the same source must preserve order, and
        # batching must never substitute another session's destination.
        for copy in range(2):
            for i in range(64):
                index = (i * 17 + turn) % 64
                data = payloads[index] + bytes([copy])
                upstream.sendto(data, remotes[index])
        for client, payload in zip(clients, payloads):
            for copy in range(2):
                data, sender = client.recvfrom(65535)
                assert sender == address and data == payload + bytes([copy]), (sender, data)
    for remote in remotes:
        upstream.sendto(b'', remote)
    for client in clients:
        assert client.recvfrom(65535) == (b'', address)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('binary', type=Path)
    parser.add_argument('out', type=Path)
    args = parser.parse_args()
    root = args.out
    root.mkdir()
    with tempfile.TemporaryDirectory() as td, ExitStack() as stack:
        config = Path(td) / 'udp.acl'
        upstream = datagram_socket(stack)
        port = free_port(socket.SOCK_DGRAM)
        config.write_text(listener_config(port, upstream.getsockname()[1]))
        trace = root / 'syscalls.txt'
        names = 'sendto,recvfrom,recvmmsg,sendmmsg,epoll_pwait,epoll_wait'
        command = ['strace', '-D', '-f', '-c', '-e', 'trace=' + names, '-o', trace,
                   args.binary, '--config', config]
        with running(command, '0-3', root / 'gateway.log'):
            exercise(stack, upstream, ('127.0.0.1', port))
        for _ in range(100):
            if trace.exists() and 'total' in trace.read_text():
                break
            time.sleep(.05)
        else:
            raise RuntimeError('missing strace summary')
        calls = {cols[-1]: int(cols[3]) for cols in map(str.split, trace.read_text().splitlines())
                 if cols and cols[-1] in names.split(',')}
        assert calls['recvmmsg'] > 0 and calls['sendmmsg'] > 0
        data = dict(sessions=64, requests=8192, replies=16448, emptyReplies=64, calls=calls,
                    sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest())
        (root / 'summary.json').write_text(json.dumps(data, indent=2))
        print(data)


if __name__ == '__main__':
    main()
