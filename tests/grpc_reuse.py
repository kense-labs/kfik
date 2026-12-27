"""Validate HTTP/2 state across sequential gRPC calls to a persistent origin."""
from pathlib import Path
from queue import Queue
import socket
import socketserver
import struct
import sys
import tempfile
import time
from threading import Thread

from grpc_duplex import Client, gateway
import grpc_forwarding as h2
from h2_metered_relay import hpack_string


def trailer_block(size):
    if not size:
        return h2.GRPC_TRAILERS
    prefix = h2.GRPC_TRAILERS + b"\x00" + hpack_string(b"x-fixture")
    # Values around the default frame boundary use three HPACK length bytes.
    block = prefix + hpack_string(b"v" * (size - len(prefix) - 3))
    assert len(block) == size
    return block


class TrailerClient(Client):
    def next_frame(self, deadline):
        frame = super().next_frame(deadline)
        if frame is None:
            return None
        kind, flags, sid, payload = frame
        if sid == self.stream and flags & 1 and kind in (0, 1):
            assert kind == 1, "DATA ended the stream before its trailers"
            assert len(payload) <= 16384
            block = bytearray(payload)
            while not flags & 4:
                kind, flags, stream, fragment = super().next_frame(deadline)
                assert kind == 9 and stream == sid and len(fragment) <= 16384
                block.extend(fragment)
            assert block == self.expected_trailers, (sid, len(block), len(self.expected_trailers))
        return frame


class Origin(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.run_connection()
        except (EOFError, ConnectionError):
            return
        except Exception as error:
            self.server.errors.put(error)

    def run_connection(self):
        conn = self.request
        conn.settimeout(10)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        assert h2.read_exact(conn, len(h2.PREFACE)) == h2.PREFACE
        h2.send_frame(conn, 4, 0, 0, struct.pack("!HI", 4, 4096))
        expected = 1
        request = bytearray()
        credit = 65535
        while True:
            kind, flags, sid, data = h2.recv_frame(conn)
            if kind == 4:
                if not flags & 1:
                    h2.send_frame(conn, 4, 1, 0)
                continue
            if kind == 8:
                if sid == 0:
                    credit += int.from_bytes(data, "big")
                    assert credit <= 65535
                continue
            assert sid == expected, (sid, expected)
            if kind == 1:
                assert flags & 4
                if self.server.split:
                    self.server.started.put(sid)
                continue
            assert kind == 0
            assert len(data) <= 4096
            request.extend(data)
            if data:
                update = struct.pack("!I", len(data))
                h2.send_frame(conn, 8, 0, 0, update)
                if not flags & 1:
                    h2.send_frame(conn, 8, 0, sid, update)
            if not flags & 1:
                continue
            self.server.streams.put(sid)
            # Insert content-type once, then refer to the dynamic entry at 62.
            block = b"\x88\x40\x0ccontent-type\x10application/grpc" if sid == 1 else b"\x88\xbe"
            h2.send_frame(conn, 1, 4, sid, block)
            credit -= len(request)
            assert credit >= 0
            h2.send_frame(conn, 0, 0, sid, request)
            trailers = self.server.trailer_blocks.get(timeout=2)
            h2.send_frame(conn, 1, 5 if len(trailers) <= 16384 else 1, sid, trailers[:16384])
            if len(trailers) > 16384:
                h2.send_frame(conn, 9, 4, sid, trailers[16384:])
            request.clear()
            if sid == 17:
                h2.send_frame(conn, 7, 0, 0, struct.pack("!II", sid, 0))
                return
            expected += 2


def exercise(binary, sizes, coalesce, *, split=False):
    tcp_cork = getattr(socket, "TCP_CORK", None)
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), Origin) as server:
        server.daemon_threads = True
        server.trailer_blocks = Queue()
        server.split = split
        server.started = Queue()
        server.streams = Queue()
        server.errors = Queue()
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as directory, gateway(binary, server, Path(directory), accounting=Path(directory)) as (conn, port):
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                client = TrailerClient(conn, port, replenish_window=True)
                streams = []
                for i, size in enumerate(sizes):
                    client.expected_trailers = trailer_block((0, 16383, 16384, 16385)[i % 4] if split else 0)
                    server.trailer_blocks.put(client.expected_trailers)
                    body = b"\0" + struct.pack("!I", size) + bytes([i]) * size
                    # Put HEADERS and final DATA in the same receive batch.
                    if coalesce and tcp_cork is not None:
                        conn.setsockopt(socket.IPPROTO_TCP, tcp_cork, 1)
                    client.start(2*i+1)
                    if split:
                        # The worker must wake for DATA after the origin has
                        # accepted HEADERS, even when reusing an upload pipe.
                        assert server.started.get(timeout=3) == 2 * (i % 9) + 1
                        client.send(body[:5])
                        client.send(body[5:], end=True)
                    else:
                        client.send(body, end=True)
                    if coalesce and tcp_cork is not None:
                        conn.setsockopt(socket.IPPROTO_TCP, tcp_cork, 0)
                    assert client.until(lambda: client.ended, 5), i
                    assert client.data == body, (i, len(client.data))
                    streams.append(server.streams.get(timeout=1))
                    # END_STREAM can reach the client before the worker returns
                    # to the pool. Access logging follows result collection and
                    # worker release, so the next RPC tests sequential reuse.
                    log = Path(directory) / "access.jsonl"
                    deadline = time.monotonic() + 3
                    while not log.exists() or log.read_bytes().count(b"\n") < i + 1:
                        assert time.monotonic() < deadline, ("missing completed RPC", i)
                        time.sleep(0.002)
                assert streams == [2 * (i % 9) + 1 for i in range(len(sizes))], streams
        finally:
            server.shutdown()
            thread.join()
            if not server.errors.empty():
                raise server.errors.get()


def main(binary):
    exercise(binary, [8192] * 12, False)
    # Including the 5-byte gRPC prefix, test exactly the negotiated
    # 4096-byte stream window and both adjacent sizes on warm streams.
    exercise(binary, [0, 0, 4090, 4091, 4092, 128, 8192, 1, 0, 16, 4091, 4092], True)
    exercise(binary, [1, 4091, 8192] * 12, False, split=True)
    print("PASS 36 delayed uploads across four upstream sessions")
    print("PASS persistent gRPC streams, dynamic HPACK, window replenishment and GOAWAY reconnect")


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))
