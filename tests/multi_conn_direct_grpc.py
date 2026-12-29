"""Verify concurrent multi-connection direct-gRPC multiplexing (other_conns == true).

Opens 16 simultaneous h2c gRPC connections to a single kfik gateway so every
edge_worker handles multiple concurrent connections, drives 20 unary gRPC
requests per connection (320 total) with trailing HEADERS(END_STREAM), and
asserts 100% success, exact body/trailer fidelity, and origin connection reuse in a 48-stream burst.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import Queue
import socket
import socketserver
import struct
import sys
import tempfile
import threading
import time

from grpc_duplex import gateway, literal
import grpc_forwarding as h2


CONNS = 16
CALLS_PER_CONN = 20


class MultiConnOrigin(socketserver.BaseRequestHandler):
    def handle(self):
        conn = self.request
        conn.settimeout(15)
        conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        try:
            assert h2.read_exact(conn, len(h2.PREFACE)) == h2.PREFACE
            # Advertise MAX_CONCURRENT_STREAMS=64 so direct_grpc multiplexes >16 streams cleanly.
            h2.send_frame(conn, 4, 0, 0, struct.pack("!HI", 3, 64))
            streams = {}
            while True:
                kind, flags, sid, data = h2.recv_frame(conn)
                if kind == 4:
                    if not (flags & 1):
                        h2.send_frame(conn, 4, 1, 0)
                    continue
                if kind == 8 or kind == 6:
                    if kind == 6 and not (flags & 1):
                        h2.send_frame(conn, 6, 1, 0, data)
                    continue
                if kind == 7:
                    return
                if kind == 1:
                    streams.setdefault(sid, bytearray())
                    if flags & 1:
                        self._reply(conn, sid, bytes(streams.pop(sid)))
                elif kind == 0:
                    buf = streams.setdefault(sid, bytearray())
                    buf.extend(data)
                    if data:
                        upd = struct.pack("!I", len(data))
                        h2.send_frame(conn, 8, 0, 0, upd)
                        if not (flags & 1):
                            h2.send_frame(conn, 8, 0, sid, upd)
                    if flags & 1:
                        self._reply(conn, sid, bytes(streams.pop(sid)))
        except (EOFError, ConnectionError, OSError):
            return
        except Exception as exc:
            self.server.errors.put(exc)

    def _reply(self, conn, sid, body):
        if body[5:].startswith(b"burst-stream="):
            with self.server.burst_lock:
                self.server.burst_peers.add(conn.getpeername())
        h2.send_frame(conn, 1, 4, sid, b"\x88\x5f\x10application/grpc")
        h2.send_frame(conn, 0, 0, sid, body)
        h2.send_frame(conn, 1, 5, sid, h2.GRPC_TRAILERS)


def check_trailers(flags, data):
    # The fixture emits a single fixed HPACK block with grpc-status = 0.
    assert flags & 5 == 5, "trailers missing END_HEADERS or END_STREAM"
    assert data == h2.GRPC_TRAILERS, f"unexpected gRPC trailers: {data!r}"


def run_client(port, cid, barrier):
    sock = socket.create_connection(("127.0.0.1", port), timeout=15)
    sock.settimeout(15)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        sock.sendall(h2.PREFACE)
        h2.send_frame(sock, 4, 0, 0)
        # Wait until all CONNS clients are connected so other_conns == true everywhere.
        barrier.wait(timeout=10)
        req_hdrs = (
            b"\x83\x86"
            + literal(b":path", b"/grpc.Probe/Call")
            + literal(b":authority", f"127.0.0.1:{port}".encode("ascii"))
            + literal(b"content-type", b"application/grpc")
            + literal(b"te", b"trailers")
        )
        for call in range(CALLS_PER_CONN):
            sid = 1 + call * 2
            payload = f"conn={cid}:call={call}".encode("ascii")
            msg = struct.pack("!BI", 0, len(payload)) + payload
            h2.send_frame(sock, 1, 4, sid, req_hdrs)
            h2.send_frame(sock, 0, 1, sid, msg)
            got_headers = False
            got_trailers = False
            got_body = bytearray()
            while not got_trailers:
                kind, flags, rsid, data = h2.recv_frame(sock)
                if kind == 4:
                    if not (flags & 1):
                        h2.send_frame(sock, 4, 1, 0)
                    continue
                if kind in (6, 8):
                    if kind == 6 and not (flags & 1):
                        h2.send_frame(sock, 6, 1, 0, data)
                    continue
                assert rsid == sid, f"conn {cid}: unexpected sid {rsid} != {sid}"
                if kind == 1:
                    if not got_headers:
                        assert flags & 4 and not flags & 1, "incomplete or premature initial headers"
                        got_headers = True
                    else:
                        check_trailers(flags, data)
                        got_trailers = True
                elif kind == 0:
                    got_body.extend(data)
            assert bytes(got_body) == msg, f"conn {cid} call {call}: body mismatch"
    finally:
        sock.close()


def run_burst_48_streams(port):
    """Send 48 concurrent in-flight unary gRPC streams on a single h2c connection."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=15)
    sock.settimeout(15)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    try:
        sock.sendall(h2.PREFACE)
        h2.send_frame(sock, 4, 0, 0)
        req_hdrs = (
            b"\x83\x86"
            + literal(b":path", b"/grpc.Probe/Call")
            + literal(b":authority", f"127.0.0.1:{port}".encode("ascii"))
            + literal(b"content-type", b"application/grpc")
            + literal(b"te", b"trailers")
        )
        expected = {}
        for i in range(48):
            sid = 1 + i * 2
            payload = f"burst-stream={i}".encode("ascii")
            msg = struct.pack("!BI", 0, len(payload)) + payload
            expected[sid] = msg
            h2.send_frame(sock, 1, 4, sid, req_hdrs)
            h2.send_frame(sock, 0, 1, sid, msg)
        bodies = {sid: bytearray() for sid in expected}
        done = set()
        got_hdr = set()
        while len(done) < len(expected):
            kind, flags, rsid, data = h2.recv_frame(sock)
            if kind == 4:
                if not (flags & 1):
                    h2.send_frame(sock, 4, 1, 0)
                continue
            if kind in (6, 8):
                if kind == 6 and not (flags & 1):
                    h2.send_frame(sock, 6, 1, 0, data)
                continue
            assert rsid in expected, f"burst: unexpected sid {rsid}"
            if kind == 1:
                if rsid not in got_hdr:
                    assert not flags & 1, f"burst sid {rsid}: response ended before body"
                    assert flags & 4, "incomplete initial headers"
                    got_hdr.add(rsid)
                else:
                    check_trailers(flags, data)
                    done.add(rsid)
            elif kind == 0:
                bodies[rsid].extend(data)
        for sid, msg in expected.items():
            assert bytes(bodies[sid]) == msg, f"burst sid {sid}: body mismatch"
    finally:
        sock.close()


def main():
    if not sys.platform.startswith("linux"):
        print("SKIP: multi-connection direct gRPC stress requires Linux scheduling")
        return
    binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else "build/kfik").resolve())
    with socketserver.ThreadingTCPServer(("127.0.0.1", 0), MultiConnOrigin) as server:
        server.daemon_threads = True
        server.errors = Queue()
        server.burst_lock = threading.Lock()
        server.burst_peers = set()
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as directory, gateway(binary, server, Path(directory)) as (probe_conn, port):
                probe_conn.close()
                barrier = threading.Barrier(CONNS)
                with ThreadPoolExecutor(max_workers=CONNS) as pool:
                    futs = [pool.submit(run_client, port, i, barrier) for i in range(CONNS)]
                    for f in futs:
                        f.result()
                try:
                    run_burst_48_streams(port)
                finally:
                    with server.burst_lock:
                        burst_connections = len(server.burst_peers)
                    print(f"48-stream burst used {burst_connections} origin connections", flush=True)
                assert burst_connections == 1, "cold streams did not share the 64-stream origin connection"
                assert server.errors.empty(), f"origin error: {server.errors.get()}"
        finally:
            server.shutdown()
    print(f"PASS: multi_conn_direct_grpc ({CONNS} concurrent conns x {CALLS_PER_CONN} calls + 48-stream single-conn burst = {CONNS * CALLS_PER_CONN + 48}/368 OK)")


if __name__ == "__main__":
    main()
