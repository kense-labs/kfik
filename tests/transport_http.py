"""Loopback regression tests for request replay, response boundaries and HTTP/2 parking."""
from contextlib import ExitStack, closing, contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import gzip
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

from grpc_duplex import literal
from grpc_forwarding import send_frame
from h2_route_policy import RecordingClient
from listener_reload import free_port, start_server, tcp_listening, wait_for


MIB = 1024**2
posts = []
shadows = []


class Backend(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *_):
        pass

    def do_POST(self):
        data = self.rfile.read(int(self.headers['Content-Length']))
        if self.path == '/echo':
            self.reply(data)
            return
        posts.append((self.server.server_port, self.path, data))
        self.close_connection = True

    def reply(self, body):
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        self.send_response(200)
        if self.path != '/unknown-length':
            self.send_header('Content-Length', '31415')
        self.end_headers()

    def do_GET(self):
        if self.headers.get('X-Kense-Shadow') == '1':
            shadows.append((self.server.server_port, self.path))
        if self.path == '/cached':
            self.send_response(304)
            self.send_header('Content-Length', '31415')
            self.end_headers()
        elif self.path.startswith('/bulk/'):
            size = int(self.path.split('/')[-1])
            self.close_connection = True
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            framing = self.path.split('/')[2]
            if framing == 'length':
                self.send_header('Content-Length', str(size * MIB))
            if framing == 'chunked':
                self.send_header('Transfer-Encoding', 'chunked')
            self.send_header('Connection', 'close')
            self.end_headers()
            try:
                for _ in range(size):
                    if framing == 'chunked':
                        self.wfile.write(b'100000\r\n')
                    self.wfile.write(b'z' * MIB)
                    if framing == 'chunked':
                        self.wfile.write(b'\r\n')
                if framing == 'chunked':
                    self.wfile.write(b'0\r\n\r\n')
            except OSError:
                pass
        else:
            self.reply(self.path.encode())


@contextmanager
def gateway(binary, services, routes='routers "web" { rule = "!Path(`/missing`)" service = "origin" }'):
    with tempfile.TemporaryDirectory() as work:
        port = free_port(socket.SOCK_STREAM)
        config = Path(work) / 'gateway.acl'
        config.write_text(f'entrypoints "web" {{ address = "127.0.0.1:{port}" }}\n{services}\n{routes}\n')
        proc = subprocess.Popen([binary, '--config', config], cwd=work)
        try:
            wait_for(lambda: proc.poll() is None and tcp_listening(port), 'gateway failed to start')
            yield port, proc, config
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def origins(ports, base=''):
    entries = ', '.join(f'{{ url = "http://127.0.0.1:{p}{base}" }}' for p in ports)
    return 'services "origin" { load_balancer { servers = [' + entries + '] } }'


def request(client, method, path, **kwargs):
    client.request(method, path, **kwargs)
    response = client.getresponse()
    return response, response.read()


def verify_forward(binary, ports):
    for base in ['/api', '/api/', '/']:
        with gateway(binary, origins(ports[:1], base)) as (port, _, _), closing(HTTPConnection('127.0.0.1', port, timeout=3)) as c:
            r, data = request(c, 'GET', '/items?num=1')
            assert r.status == 200 and data == (base.rstrip('/') + '/items?num=1').encode(), data
    print('PASS GW-39 root and both /api base forms preserve path and query')
    for count in (1, 2):
        with gateway(binary, origins(ports[:count])) as (port, _, _), closing(HTTPConnection('127.0.0.1', port, timeout=3)) as c:
            if count == 1:
                assert request(c, 'GET', '/warmup')[1] == b'/warmup'
            posts.clear()
            r, _ = request(c, 'POST', '/count', body=b'item-1')
            assert r.status == 502 and len(posts) == 1 and posts[0][1:] == ('/count', b'item-1'), (r.status, posts)
        with gateway(binary, origins(ports[:count])) as (port, _, _), socket.create_connection(('127.0.0.1', port), timeout=3) as sock:
            client = RecordingClient(sock, port)
            h2_headers(client, 1, 'GET', '/warmup')
            assert client.until(lambda: client.ended)
            posts.clear()
            h2_headers(client, 3, 'POST', '/count', end=False)
            client.send(b'item-2', end=True)
            assert client.until(lambda: client.ended), posts
            assert len(posts) == 1 and posts[0][1:] == ('/count', b'item-2'), posts
            assert b'502' in client.response_headers[3][0], client.response_headers
    print('PASS GW-29 one POST per request after a lost response on reused and multi-origin connections')
    routes = '''middlewares "zip" { type = "compress" min_size = 64 level = 6 }
routers "web" { rule = "PathPrefix(`/`)" service = "origin" middlewares = ["zip"] }'''
    with gateway(binary, origins(ports[:1]), routes) as (port, _, _):
        for framing, size in [('close', 63), ('close', 64), ('close', 65), ('length', 65), ('chunked', 65)]:
            with closing(HTTPConnection('127.0.0.1', port, timeout=30)) as c:
                r, data = request(c, 'GET', f'/bulk/{framing}/{size}', headers={'Accept-Encoding': 'gzip'})
                if r.getheader('Content-Encoding') == 'gzip':
                    data = gzip.decompress(data)
                if size <= 64:
                    assert r.status == 200 and data == b'z' * (size * MIB), (r.status, len(data))
                else:
                    assert r.status == 502 and b'bad_gateway' in data, (r.status, len(data))
    print('PASS GW-30 63 and 64 MiB match byte for byte, 65 MiB rejected before headers')


def h2_headers(client, stream, method, path, end=True):
    client.focus(stream)
    block = literal(b':method', method.encode()) + b'\x86' + literal(b':path', path.encode())
    block += literal(b':authority', f'127.0.0.1:{client.port}'.encode())
    send_frame(client.conn, 1, 5 if end else 4, stream, block)


def verify_sampling(binary, ports):
    services = origins(ports[:1]) + '\n' + origins(ports[1:]).replace('"origin"', '"shadow"')
    routes = '\n'.join(
        f'routers "{name}" {{ rule = "PathPrefix(`/{name}/`)" service = "origin" mirror_service = "shadow" mirror_percent = 1 }}'
        for name in ('one', 'two'))
    shadows.clear()
    with gateway(binary, services, routes) as (port, _, _), closing(HTTPConnection('127.0.0.1', port, timeout=3)) as c:
        for i in range(200):
            for name in ('one', 'two'):
                path = f'/{name}/{i}'
                assert request(c, 'GET', path)[1] == path.encode()
        wait_for(lambda: len(shadows) >= 4, 'mirror delivery')
        assert len(shadows) == len(set(shadows)) == 4, shadows
        for name in ('one', 'two'):
            assert sum(p == ports[1] and path.startswith(f'/{name}/') for p, path in shadows) == 2, shadows
    print('PASS GW-58 alternating routes each mirror 2/200 requests')


def verify_metadata(binary, ports):
    with gateway(binary, origins(ports[:1])) as (port, _, _):
        with closing(HTTPConnection('127.0.0.1', port, timeout=3)) as c:
            for method, path, status, length in [('HEAD', '/resource', 200, '31415'), ('GET', '/cached', 304, '31415'),
                                                  ('HEAD', '/unknown-length', 200, None), ('HEAD', '/missing', 404, None)]:
                r, data = request(c, method, path)
                assert r.status == status and not data, (r.status, data)
                if path != '/missing':
                    assert r.getheader('Content-Length') == length, r.getheaders()
                assert request(c, 'GET', '/after')[1] == b'/after'
        # Use a raw pipelined connection to detect even a body discarded by a client library.
        with socket.create_connection(('127.0.0.1', port), timeout=3) as sock:
            sock.sendall(b'HEAD /missing HTTP/1.1\r\nHost: local\r\n\r\nGET /after HTTP/1.1\r\nHost: local\r\nConnection: close\r\n\r\n')
            raw = b''.join(iter(lambda: sock.recv(65536), b''))
            assert raw.startswith(b'HTTP/1.1 404') and raw.split(b'\r\n\r\n', 1)[1].startswith(b'HTTP/1.1 200'), raw
        with socket.create_connection(('127.0.0.1', port), timeout=3) as sock:
            client = RecordingClient(sock, port)
            for stream, method, path in [(1, 'HEAD', '/resource'), (3, 'GET', '/cached'), (5, 'HEAD', '/missing')]:
                h2_headers(client, stream, method, path)
                assert client.until(lambda: client.ended) and not client.data, client.data
                headers = client.response_headers[stream][0]
                if stream == 5:
                    assert headers.startswith(b'\x8d'), headers
                else:
                    assert b'31415' in headers, headers
        print('PASS GW-46 GW-48 HEAD and 304 metadata, bodyless HTTP/1.1 and HTTP/2 errors')
        with ExitStack() as stack:
            # Occupy more client sockets than the 16 edge workers with incomplete uploads.
            clients = []
            for _ in range(20):
                sock = stack.enter_context(socket.create_connection(('127.0.0.1', port), timeout=3))
                client = RecordingClient(sock, port)
                h2_headers(client, 1, 'POST', '/echo', end=False)
                clients.append(client)
            time.sleep(.15)
            with closing(HTTPConnection('127.0.0.1', port, timeout=2)) as c:
                assert request(c, 'GET', '/sibling')[1] == b'/sibling'
            for client in clients:
                client.send(b'still here', end=True)
                assert client.until(lambda: client.ended, 3) and client.data == b'still here', client.data
        print('PASS GW-49 20 paused uploads permit a short request and resume with exact payload')


def main(binary):
    with ExitStack() as stack:
        ports = [start_server(stack, ThreadingHTTPServer, Backend) for _ in range(2)]
        verify_forward(binary, ports)
        verify_metadata(binary, ports)
        verify_sampling(binary, ports)


if __name__ == '__main__':
    main(str(Path(sys.argv[1]).resolve()))
