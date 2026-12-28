"""End-to-end backpressure, half-close and tunnel cleanup on Linux."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from listener_reload import free_port


def read_exact(peer, size):
    data = bytearray()
    while len(data) < size:
        part = peer.recv(min(65536, size - len(data)))
        assert part, (len(data), size)
        data.extend(part)
    return bytes(data)


def send_body(peer, body):
    peer.sendall(body)
    peer.shutdown(socket.SHUT_WR)


def verify(src, dst, body):
    # Cross a request/response boundary before FIN so the origin is connected.
    src.sendall(b"ping")
    assert read_exact(dst, 4) == b"ping"
    dst.sendall(b"pong")
    assert read_exact(src, 4) == b"pong"
    with ThreadPoolExecutor(1) as sender:
        task = sender.submit(send_body, src, body)
        time.sleep(.12)
        assert not task.done(), "transfer never encountered backpressure"
        received = read_exact(dst, len(body))
        task.result(timeout=10)
    assert received == body
    assert dst.recv(1) == b""
    digest = hashlib.sha256(received).digest()
    dst.sendall(digest)
    dst.shutdown(socket.SHUT_WR)
    assert read_exact(src, len(digest)) == digest
    assert src.recv(1) == b""


def verify_concurrent_tunnels(connect, server, body):
    """One blocked reader in each direction must leave 254 siblings live."""
    with ExitStack() as stack:
        pairs = []
        for i in range(256):
            client = stack.enter_context(closing(connect()))
            token = i.to_bytes(4, 'big')
            client.sendall(token)
            origin = stack.enter_context(closing(server.accept()[0]))
            origin.settimeout(10)
            assert read_exact(origin, 4) == token
            origin.sendall(token)
            assert read_exact(client, 4) == token
            pairs.append((client, origin))
        blocked = [pairs[0], pairs[1][::-1]]
        with ThreadPoolExecutor(2) as pool:
            senders = [pool.submit(send_body, src, body) for src, _ in blocked]
            time.sleep(.12)
            assert all(not future.done() for future in senders), 'missing backpressure'
            for turn in range(4):
                tokens = [(turn * 256 + i).to_bytes(4, 'big') * 8 for i in range(2, 256)]
                for (client, _), token in zip(pairs[2:], tokens):
                    client.sendall(token)
                for (_, origin), token in zip(pairs[2:], tokens):
                    assert read_exact(origin, 32) == token
                    origin.sendall(token[::-1])
                for (client, _), token in zip(pairs[2:], tokens):
                    assert read_exact(client, 32) == token[::-1]
            assert all(not future.done() for future in senders), 'backpressure released too early'
            for (src, dst), future in zip(blocked, senders):
                assert read_exact(dst, len(body)) == body
                future.result(timeout=10)
                assert dst.recv(1) == b''
                dst.sendall(b'final')
                dst.shutdown(socket.SHUT_WR)
                assert read_exact(src, 5) == b'final'
                assert src.recv(1) == b''
    print("PASS 256 simultaneous tunnels, 1,016 sibling exchanges under bidirectional backpressure")


def idle_epoll_workers(pid):
    result = {}
    # Kernel symbols vary and some runners mask wchan. Identify epoll_wait,
    # epoll_pwait and epoll_pwait2 by the blocked syscall on those kernels.
    epoll_calls = {"x86_64": {"232", "281", "441"}, "aarch64": {"22", "441"}}.get(os.uname().machine, set())
    for task in (Path("/proc") / str(pid) / "task").iterdir():
        channel = (task / "wchan").read_text().strip()
        if ("epoll" in channel or channel.startswith("ep_poll")
                or (channel in ("0", "") and (task / "syscall").read_text().split()[0] in epoll_calls)):
            line, = (line for line in (task / "status").read_text().splitlines()
                     if line.startswith("voluntary_ctxt_switches:"))
            result[task.name] = int(line.split()[1])
    return result


def verify_idle(pid):
    # No connections yet. The tunnel inbox has a wakeup fd for new work.
    time.sleep(1)
    before = idle_epoll_workers(pid)
    start = time.monotonic()
    time.sleep(3)
    after = idle_epoll_workers(pid)
    elapsed = time.monotonic() - start
    rates = [(after[t] - before[t]) / elapsed for t in after.keys() & before.keys()]
    if not rates or max(rates) >= 3:
        raise RuntimeError(f"idle epoll worker wakeups/s {sorted(rates)}")
    print("idle epoll worker peak wakeups/s", max(rates))


def main(binary):
    if not sys.platform.startswith("linux"):
        print("SKIP: tunnel idle-worker verification requires Linux /proc")
        return
    with tempfile.TemporaryDirectory() as work, socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        server.settimeout(8)
        port = free_port(socket.SOCK_STREAM)
        config = Path(work) / "test.acl"
        config.write_text(f"""
shutdown_timeout_secs {{ shutdown_timeout_secs = 2 }}
entrypoints "stream" {{ address = "127.0.0.1:{port}" protocol = "tcp" tcp_service = "echo" }}
routers "stream" {{ rule = "PathPrefix(`/`)" service = "echo" entrypoints = ["stream"] }}
services "echo" {{ load_balancer {{ servers = [{{ url = "tcp://127.0.0.1:{server.getsockname()[1]}" }}] }} }}
""")
        process = subprocess.Popen([binary, "--config", str(config)], cwd=work)
        try:
            verify_idle(process.pid)

            def connect():
                try:
                    return socket.create_connection(("127.0.0.1", port), timeout=10)
                except ConnectionRefusedError:
                    return None

            deadline = time.monotonic() + 10
            peer = connect()
            while peer is None and process.poll() is None and time.monotonic() < deadline:
                time.sleep(.025)
                peer = connect()
            assert peer is not None
            body = os.urandom(16 * 1024 * 1024)
            for reverse in (False, True):
                with closing(peer) as client:
                    client.sendall(b"start")
                    with closing(server.accept()[0]) as origin:
                        origin.settimeout(10)
                        assert read_exact(origin, 5) == b"start"
                        if reverse:
                            verify(origin, client, body)
                        else:
                            verify(client, origin, body)
                peer = connect()
            with closing(peer):
                peer.sendall(b"request")
                peer.shutdown(socket.SHUT_WR)
                with closing(server.accept()[0]) as origin:
                    origin.settimeout(5)
                    assert read_exact(origin, 7) == b"request"
                    assert origin.recv(1) == b""
                    origin.sendall(b"response")
                    assert read_exact(peer, 8) == b"response"
            verify_concurrent_tunnels(connect, server, body)
            with closing(connect()) as peer:
                peer.sendall(b"last")
                with closing(server.accept()[0]) as origin:
                    origin.settimeout(5)
                    assert read_exact(origin, 4) == b"last"
                    # Leave both ends open until the configured drain deadline.
                    started = time.monotonic()
                    process.terminate()
                    origin.settimeout(6)
                    assert origin.recv(1) == b""
                    assert time.monotonic() - started >= 1.8
                    assert process.wait(timeout=max(0, 6 - (time.monotonic() - started))) == 0
                    assert peer.recv(1) == b""
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    print("PASS 16 MiB backpressure and TCP half-close in both directions, active tunnel shutdown")


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))
