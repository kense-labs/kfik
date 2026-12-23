#!/usr/bin/env python3
"""Exercise the UDP session contract through a real gateway and loopback peers."""

import argparse
from contextlib import contextmanager, ExitStack
from pathlib import Path
import socket
import subprocess
import tempfile
import time

from listener_reload import free_port


def datagram_socket(stack):
    sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.4)
    return sock


def listener_config(port, backend, policy=""):
    return f'''
mode {{ kind = "standalone" }}
providers {{ file {{ watch = true }} }}
entrypoints "udp" {{ protocol = "udp" address = "127.0.0.1:{port}" {policy} }}
routers "udp" {{ rule = "PathPrefix(`/`)" service = "udp" entrypoints = ["udp"] }}
services "udp" {{ load_balancer {{ servers = [{{ url = "udp://127.0.0.1:{backend}" }}] }} }}
'''


@contextmanager
def gateway(binary, policy=""):
    with tempfile.TemporaryDirectory(prefix="kgw-udp-sessions-") as tmp, ExitStack() as stack:
        upstream = datagram_socket(stack)
        port = free_port(socket.SOCK_DGRAM)
        path = Path(tmp) / "gateway.acl"
        address = ("127.0.0.1", port)
        backend = upstream.getsockname()[1]
        path.write_text(listener_config(port, backend, policy))
        log_path = Path(tmp) / "gateway.log"
        with log_path.open("wb") as log:
            child = subprocess.Popen([binary, "--config", str(path)], cwd=tmp, stdout=log, stderr=log)
        try:
            yield stack, upstream, address, path
        except Exception:
            print(log_path.read_text(errors="replace")[-3500:], flush=True)
            raise
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def forward(client, upstream, address, payload):
    client.sendto(payload, address)
    packet, relay = upstream.recvfrom(65535)
    assert packet == payload, (packet, payload)
    return relay


def reply(client, upstream, address, relay, payload):
    upstream.sendto(payload, relay)
    packet, source = client.recvfrom(65535)
    assert packet == payload and source == address, (packet, source)


def exchange(client, upstream, address, payload=b"test"):
    relay = forward(client, upstream, address, payload)
    reply(client, upstream, address, relay, payload)
    return relay


def wait_for_gateway(client, upstream, address):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        try:
            return exchange(client, upstream, address)
        except socket.timeout:
            pass
    raise AssertionError("gateway did not relay UDP datagrams")


def expect_silence(sock, duration=0.23):
    timeout = sock.gettimeout()
    sock.settimeout(duration)
    try:
        packet, addr = sock.recvfrom(65535)
    except socket.timeout:
        return
    finally:
        sock.settimeout(timeout)
    raise AssertionError(f"unexpected datagram {packet!r} from {addr}")


def verify_sessions(binary):
    policy = "udp_max_sessions = 1 udp_session_timeout_secs = 1"
    with gateway(binary, policy) as (stack, upstream, address, config):
        first = datagram_socket(stack)
        second = datagram_socket(stack)
        unrelated = datagram_socket(stack)
        first_relay = wait_for_gateway(first, upstream, address)
        assert exchange(first, upstream, address, b"") == first_relay
        print("PASS zero-length requests and responses keep the same UDP session", flush=True)

        unrelated.sendto(b"other peer", first_relay)
        expect_silence(first, 0.1)
        assert exchange(first, upstream, address, b"configured peer") == first_relay
        print("PASS replies from an unrelated socket are discarded", flush=True)

        second.sendto(b"at capacity", address)
        expect_silence(upstream)
        assert exchange(first, upstream, address, b"first stays admitted") == first_relay
        print("PASS full UDP policy preserves the admitted client's upstream socket", flush=True)

        time.sleep(1.25)
        second_relay = exchange(second, upstream, address, b"after first expires")
        assert second_relay != first_relay
        print("PASS expired session frees capacity on the same listener", flush=True)

        # Keep sending with no upstream replies. The reply timer still expires
        # and the next datagram obtains a fresh connected socket.
        relays = {second_relay}
        for _ in range(6):
            time.sleep(0.25)
            relays.add(forward(second, upstream, address, b"unanswered"))
        assert len(relays) > 1, relays
        print("PASS traffic with a silent upstream cannot keep a session alive", flush=True)

        before_reload = exchange(second, upstream, address, b"before policy reload")
        # Replace through the watched file. A policy change retires the old
        # session and allows two fresh sessions on the same server address.
        next_policy = "udp_max_sessions = 2 udp_session_timeout_secs = 4"
        pending = config.with_suffix(".next")
        pending.write_text(listener_config(address[1], upstream.getsockname()[1], next_policy))
        pending.replace(config)
        time.sleep(0.68)
        assert exchange(second, upstream, address, b"new policy second") != before_reload
        exchange(first, upstream, address, b"new policy first")
        print("PASS reloaded session limit applies without rebinding the listener", flush=True)


def verify_shared_limit(binary):
    """Race new sessions on one listener and check existing session ownership."""
    limit = 17
    policy = f"udp_max_sessions = {limit} udp_session_timeout_secs = 12"
    with gateway(binary, policy) as (stack, upstream, address, _):
        clients = [datagram_socket(stack) for _ in range(128)]
        for client in clients:
            client.settimeout(3)
        first = wait_for_gateway(clients[0], upstream, address)
        upstream.settimeout(3)
        # Submit the entire burst before collecting any replies. The admitted
        # peers can arrive in any order, but the quota is per entrypoint.
        payloads = [b"admit" + i.to_bytes(2, "big") for i in range(len(clients))]
        for client, data in zip(clients[1:], payloads[1:]):
            client.sendto(data, address)
        admitted = {0: first}
        for _ in range(limit - 1):
            packet, relay = upstream.recvfrom(65535)
            index = payloads.index(packet)
            assert index not in admitted and relay not in admitted.values(), (index, relay)
            admitted[index] = relay
            reply(clients[index], upstream, address, relay, packet)
        expect_silence(upstream)
        for index, relay in admitted.items():
            assert exchange(clients[index], upstream, address, payloads[index]) == relay
        for index, client in enumerate(clients):
            if index not in admitted:
                client.sendto(payloads[index], address)
        expect_silence(upstream)
        print("PASS 128 clients share an exact 17-session listener limit and preserve peers", flush=True)


def verify_capacity(binary, count):
    with gateway(binary) as (stack, upstream, address, _):
        first = datagram_socket(stack)
        first_relay = wait_for_gateway(first, upstream, address)
        for i in range(1, count):
            client = datagram_socket(stack)
            exchange(client, upstream, address, str(i).encode())
        if count == 10000:
            extra = datagram_socket(stack)
            extra.sendto(b"over default limit", address)
            expect_silence(upstream)
        assert exchange(first, upstream, address, b"earliest client still admitted") == first_relay
        print(f"PASS {count:,} simultaneous UDP sessions with default capacity", flush=True)


def verify_validation(binary):
    with tempfile.TemporaryDirectory(prefix="kgw-udp-policy-") as tmp:
        config = Path(tmp) / "gateway.acl"
        for policy, valid in (
            ("udp_max_sessions = 1 udp_session_timeout_secs = 1", True),
            ("udp_max_sessions = 1e0 udp_session_timeout_secs = 1.0", True),
            ("udp_max_sessions = 0", False),
            ("udp_max_sessions = 1.5", False),
            ("udp_session_timeout_secs = 0", False),
            ("udp_session_timeout_secs = -1", False),
            ('udp_max_sessions = "1"', False),
            ("udp_max_sessions = 18446744073709551616", True),
        ):
            config.write_text(listener_config(12345, 12346, policy))
            proc = subprocess.run([binary, "validate", "--config", str(config)],
                                  capture_output=True, text=True, timeout=8)
            assert (proc.returncode == 0) == valid, (policy, proc.stdout, proc.stderr)
        print("PASS UDP ACL numeric bounds and accepted spellings", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda path: str(Path(path).resolve()))
    parser.add_argument("--sessions", type=int, default=300)
    args = parser.parse_args()
    verify_validation(args.binary)
    verify_sessions(args.binary)
    verify_shared_limit(args.binary)
    verify_capacity(args.binary, args.sessions)
