"""Loopback HTTP/2 tests for gRPC credit, draining, settings and reload."""
from contextlib import contextmanager
from pathlib import Path
from queue import Queue
from socketserver import BaseRequestHandler, ThreadingTCPServer
from threading import Thread
import signal
import socket
import struct
import sys
import time

from grpc_duplex import Client, FIRST, SECOND
import grpc_forwarding as h2
from transport_http import gateway, origins, free_port


CHUNK = b'\x00' + (23995).to_bytes(4, 'big') + b'a' * 23995


class Handler(BaseRequestHandler):
    def handle(self):
        sock, server = self.request, self.server
        sock.settimeout(5)
        try:
            assert h2.read_exact(sock, len(h2.PREFACE)) == h2.PREFACE
            server.connections.put(self.client_address)
            h2.send_frame(sock, 4, 0, 0, struct.pack('!HI', 3, 1))
            if server.mode == 'limit':
                h2.send_frame(sock, 4, 0, 0, struct.pack('!HIHI', 4, 65535, 5, 16384))
            credit = 65535
            while True:
                kind, flags, sid, body = h2.recv_frame(sock)
                if kind == 4 and not flags & 1:
                    h2.send_frame(sock, 4, 1, 0)
                if kind == 8 and sid == 0:
                    increment = int.from_bytes(body, 'big')
                    credit += increment
                    server.returned.put(increment)
                if kind != 0:
                    continue
                server.requests.put((self.client_address, sid, body))
                if not flags & 1:
                    if server.mode == 'drain':
                        h2.send_frame(sock, 7, 0, 0, struct.pack('!II', sid, 0))
                    h2.send_frame(sock, 1, 4, sid, h2.GRPC_HEADERS)
                    h2.send_frame(sock, 0, 0, sid, FIRST)
                    continue
                if server.mode != 'drain' and (server.mode != 'limit' or body != SECOND):
                    h2.send_frame(sock, 1, 4, sid, h2.GRPC_HEADERS)
                if server.mode == 'zero':
                    h2.send_frame(sock, 4, 0, 0, struct.pack('!HI', 3, 0))
                payload = server.response
                if server.mode == 'drain':
                    self.send_large(sock, sid, payload)
                else:
                    while credit < len(payload):
                        k, _, stream, data = h2.recv_frame(sock)
                        if k == 8 and stream == 0:
                            credit += int.from_bytes(data, 'big')
                    credit -= len(payload)
                    for i in range(0, len(payload), 16384):
                        h2.send_frame(sock, 0, 0, sid, payload[i:i+16384])
                h2.send_frame(sock, 1, 5, sid, h2.GRPC_TRAILERS)
                server.sent.put(sid)
        except (ConnectionError, EOFError):
            return
        except Exception as exc:
            server.errors.put(exc)

    def send_large(self, sock, sid, payload):
        remaining = payload
        conn = stream = 65535 - len(FIRST)
        while remaining:
            n = min(len(remaining), 16384, conn, stream)
            if n:
                h2.send_frame(sock, 0, 0, sid, remaining[:n])
                conn -= n
                stream -= n
                remaining = remaining[n:]
            else:
                k, _, stream_id, data = h2.recv_frame(sock)
                if k == 8 and stream_id == 0:
                    conn += int.from_bytes(data, 'big')
                if k == 8 and stream_id == sid:
                    stream += int.from_bytes(data, 'big')


@contextmanager
def backend(mode, response=FIRST, port=0):
    with ThreadingTCPServer(('127.0.0.1', port), Handler) as srv:
        srv.mode, srv.response = mode, response
        srv.connections, srv.requests, srv.sent, srv.errors = Queue(), Queue(), Queue(), Queue()
        srv.returned = Queue()
        srv.port = srv.server_address[1]
        srv.daemon_threads = True
        t = Thread(target=srv.serve_forever, args=(.03,), daemon=True)
        t.start()
        try:
            yield srv
        finally:
            srv.shutdown()
            t.join()
            if not srv.errors.empty():
                raise srv.errors.get()


@contextmanager
def client(binary, addr, **kwargs):
    with gateway(binary, origins([addr])) as (port, proc, config):
        with socket.create_connection(('127.0.0.1', port), timeout=3) as sock:
            yield Client(sock, port, **kwargs), proc, config


def rpc(c, sid, expected):
    c.start(sid)
    c.send(FIRST, end=True)
    assert c.until(lambda: c.ended, 3) and c.data == expected, (sid, bytes(c.data)[:30], len(c.data))


def main(binary):
    with backend('blocked', CHUNK) as b, client(binary, b.port, response_window=0) as (c, _, _):
        for sid in (1, 3, 5, 7):
            c.start(sid)
            c.send(FIRST, end=True)
            assert b.sent.get(timeout=3) == sid
            assert not c.until(lambda: c.ended or c.data, .10), sid
            for stream in (0, sid):
                h2.send_frame(c.conn, 8, 0, stream, struct.pack('!I', len(CHUNK)))
            assert c.until(lambda: c.ended, 3) and c.data == CHUNK, (sid, len(c.data))
        assert b.connections.qsize() == 1
        print('PASS GW-54 delayed credit after trailers for 96,000 bytes over one origin connection')

    with backend('blocked', CHUNK) as b, client(binary, b.port, response_window=0) as (c, _, _):
        for sid in (1, 3, 5, 7):
            c.start(sid)
            c.send(FIRST, end=True)
            assert b.sent.get(timeout=3) == sid
            assert not c.until(lambda: c.ended or c.data, .10), sid
            assert b.returned.empty(), "blocked response returned credit before cancellation"
            h2.send_frame(c.conn, 3, 0, sid, struct.pack('!I', 8))
            # The origin allows only one stream. Wait for its WINDOW_UPDATE
            # before starting another call, so the two calls cannot overlap.
            assert b.returned.get(timeout=3) == len(CHUNK), sid
        c.start(9)
        c.send(FIRST, end=True)
        for stream in (0, 9):
            h2.send_frame(c.conn, 8, 0, stream, struct.pack('!I', len(CHUNK)))
        assert c.until(lambda: c.ended, 3) and c.data == CHUNK
        assert b.connections.qsize() == 1
        print('PASS GW-54 discarded bytes returned after four cancellations on one origin')

    with backend('drain', CHUNK * 4) as b, client(binary, b.port, replenish_window=True) as (c, _, _):
        c.start()
        c.send(FIRST)
        assert c.until(lambda: c.data) and c.data == FIRST
        c.send(SECOND, end=True)
        assert c.until(lambda: c.ended, 4) and c.data == FIRST + CHUNK * 4, len(c.data)
        assert [b.requests.get(timeout=1)[2] for _ in range(2)] == [FIRST, SECOND]
        print('PASS GW-55 accepted upload continues after GOAWAY, subsequent 96,000-byte response completes')

    for mode in ('limit', 'zero'):
        with backend(mode) as b, client(binary, b.port) as (c, _, _):
            if mode == 'limit':
                c.start(1)
                c.send(FIRST)
                assert c.until(lambda: c.data) and c.data == FIRST
            else:
                rpc(c, 1, FIRST)
            rpc(c, 3, FIRST)
            assert b.connections.qsize() == 2, mode
            if mode == 'limit':
                c.focus(1)
                c.send(SECOND, end=True)
                assert c.until(lambda: c.ended) and c.data == FIRST
        print('PASS GW-56 no extra streams on origin with setting', mode)

    with backend('first') as a, backend('second', SECOND) as b, client(binary, a.port) as (c, proc, cfg):
        rpc(c, 1, FIRST)
        cfg.write_text(cfg.read_text().replace(str(a.port), str(b.port)))
        proc.send_signal(signal.SIGHUP)
        time.sleep(.6)
        rpc(c, 3, SECOND)
        assert a.requests.qsize() == b.requests.qsize() == 1
        print('PASS GW-63 idle downstream session moves to new gRPC origin on reload')

    addr = free_port(socket.SOCK_STREAM)
    with client(binary, addr) as (c, _, _):
        c.start(1)
        c.send(FIRST, end=True)
        assert c.until(lambda: c.ended, 3) and b'service_unavailable' in c.data, c.data
        with backend('first', port=addr):
            rpc(c, 3, FIRST)
        print('PASS GW-40 reconnect to same service after one failed dial without reload')


if __name__ == '__main__':
    main(str(Path(sys.argv[1]).resolve()))
