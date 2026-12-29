"""Loopback tests for TLS half-close and same-port certificate rotation."""
from contextlib import contextmanager, ExitStack
from http.server import ThreadingHTTPServer
from pathlib import Path
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
import json

from transport_http import Backend, free_port, origins, start_server, tcp_listening, wait_for


def identity(path, label):
    cert, key = path / (label + '.crt'), path / (label + '.key')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-days', '1', '-nodes',
                    '-subj', f'/CN={label}', '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost',
                    '-keyout', str(key), '-out', str(cert)], check=True, capture_output=True)
    return cert, key


@contextmanager
def process(binary, config):
    proc = subprocess.Popen([binary, '--config', config], cwd=config.parent)
    try:
        yield proc
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def tls_half_close(binary, work, cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(cert, key)
    with socket.socket() as server:
        server.bind(('127.0.0.1', 0))
        server.listen()
        server.settimeout(4)
        port = free_port(socket.SOCK_STREAM)
        config = work / 'tcp.acl'
        config.write_text(f'''
entrypoints "stream" {{ address = "127.0.0.1:{port}" protocol = "tcp" tcp_service = "origin" }}
routers "stream" {{ rule = "PathPrefix(`/`)" service = "origin" entrypoints = ["stream"] }}
services "origin" {{ load_balancer {{
    servers = [{{ url = "tls://127.0.0.1:{server.getsockname()[1]}" }}]
    tls_ca_file = "{cert}"
}} }}
''')
        with process(binary, config):
            def connect():
                return socket.create_connection(('127.0.0.1', port), timeout=5)

            request = b'request' * 8192
            reply = bytes(range(256)) * 2048
            with wait_for(connect, 'tcp not ready') as client:
                client.sendall(request)
                client.shutdown(socket.SHUT_WR)
                with server.accept()[0] as raw, ctx.wrap_socket(raw, server_side=True, suppress_ragged_eofs=False) as tls:
                    tls.settimeout(5)
                    received = b''.join(iter(lambda: tls.recv(16384), b''))
                    assert received == request, len(received)
                    time.sleep(.1)
                    tls.sendall(reply)
                    tls.unwrap().close()
                result = b''.join(iter(lambda: client.recv(65536), b''))
                assert result == reply, len(result)
            print('PASS GW-02 upstream TLS close_notify after FIN and delayed 512 KiB response')


def curl(port, cert, protocol):
    result = subprocess.run(['curl', '--noproxy', '*', '--silent', '--fail', '--max-time', '2',
                             protocol, '--cacert', str(cert), f'https://127.0.0.1:{port}/probe'],
                            capture_output=True, timeout=4)
    return result.returncode == 0 and result.stdout == b'/probe'


def cert_rotation(binary, work, a, b):
    with ExitStack() as stack:
        upstream = start_server(stack, ThreadingHTTPServer, Backend)
        port = free_port(socket.SOCK_STREAM)
        config = work / 'dual.acl'

        def configure(cert, key):
            config.write_text(f'''
entrypoints "web" {{ address = "127.0.0.1:{port}" http3 = true tls {{ cert_file = "{cert}" key_file = "{key}" }} }}
{origins([upstream])}
routers "probe" {{ rule = "PathPrefix(`/`)" service = "origin" }}
''')

        configure(*a)
        with process(binary, config) as proc:
            wait_for(lambda: tcp_listening(port), 'dual listener failed')
            for i, (new, old) in enumerate([(a, b), (b, a), (a, b)]):
                if i:
                    configure(*new)
                    proc.send_signal(signal.SIGHUP)
                for protocol in ('--http1.1', '--http3-only'):
                    wait_for(lambda: curl(port, new[0], protocol), f'certificate not active for {protocol} {new[0]}')
                    assert not curl(port, old[0], protocol), (protocol, 'old certificate still active')
                print('PASS GW-18 new HTTPS and HTTP/3 handshakes trust only', new[0].name)


def verify_peer(binary, work, cert, key):
    with ExitStack() as stack:
        upstream = start_server(stack, ThreadingHTTPServer, Backend)
        port = free_port(socket.SOCK_STREAM)
        config = work / 'ip.acl'
        log = work / 'access.jsonl'
        config.write_text(f"""
entrypoints "web" {{ address = "127.0.0.1:{port}" http3 = true tls {{ cert_file = "{cert}" key_file = "{key}" }} }}
access_log {{ enabled = true file = "{log}" }}
{origins([upstream])}
routers "one" {{ rule = "ClientIP(`127.0.0.1`)" service = "origin" }}
routers "two" {{ rule = "ClientIP(`127.0.0.2`)" service = "origin" }}
""")
        expected = {}
        for protocol, version in (('--http1.1', '1.1'), ('--http2', '2'), ('--http3-only', '3')):
            for seq in range(12):
                addr = f'127.0.0.{1 + seq % 2}'
                expected[f'/{version}/{seq}'] = (addr, protocol, version)

        def fetch(path):
            addr, protocol, version = expected[path]
            result = subprocess.run(['curl', '--noproxy', '*', '--silent', '--show-error', '--max-time', '4',
                                     protocol, '--cacert', str(cert), '--interface', addr, '-w', ' %{http_version}',
                                     f'https://127.0.0.1:{port}{path}'], capture_output=True, timeout=5)
            assert result.returncode == 0 and result.stdout == f'{path} {version}'.encode(), (path, result)

        with process(binary, config):
            wait_for(lambda: tcp_listening(port), 'dual listener failed')
            with ThreadPoolExecutor(6) as pool:
                list(pool.map(fetch, expected))
        rows = [json.loads(line) for line in log.read_text().splitlines()]
        assert len(rows) == len(expected), len(rows)
        for row in rows:
            addr = expected[row['path']][0]
            assert row['client_ip'] == addr and row['router'] == ('one' if addr.endswith('.1') else 'two'), row
        print('PASS GW-47 concurrent direct HTTP/1.1, HTTP/2 and HTTP/3 routing and access logs for two client IPs')


def main(binary):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        a, b = identity(work, 'first'), identity(work, 'second')
        tls_half_close(binary, work, *a)
        cert_rotation(binary, work, a, b)
        verify_peer(binary, work, *a)


if __name__ == '__main__':
    main(str(Path(sys.argv[1]).resolve()))
