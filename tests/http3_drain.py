"""Verify the HTTP/3 shutdown stream boundary, response FIN and hard deadline."""
import ctypes as ct
from pathlib import Path
import sys
from threading import Event
import time

from http3_quic_e2e import start_backend
from protocol_drain import proxy
from quic_client import QuicClient


def control_stream(peer):
    accept = peer.lib.SSL_accept_stream
    accept.argtypes = [ct.c_void_p, ct.c_uint64]
    accept.restype = ct.c_void_p
    deadline = time.monotonic() + 2
    while time.monotonic() < deadline:
        ctrl = accept(peer.conn, 1)  # SSL_ACCEPT_STREAM_NO_BLOCK
        if ctrl:
            peer.streams.add(ctrl)
            marker = ct.create_string_buffer(1)
            peer.call(peer.lib.SSL_read, ctrl, marker, 1)
            assert marker.raw == b"\0" and peer.read_frame(ctrl)[0] == 4
            return ctrl
        peer.pump()
    raise AssertionError("missing HTTP/3 control stream")


def drain(binary, stalled):
    backend, upstream = start_backend("drain")
    late_request = Event()

    class Probe(backend.RequestHandlerClass):
        def do_GET(self):
            if self.path == "/late":
                late_request.set()
            try:
                super().do_GET()
            except (BrokenPipeError, ConnectionResetError):
                if not stalled:
                    raise

    backend.RequestHandlerClass = Probe
    try:
        with proxy(binary, upstream, "http3", timeout=2) as (proc, port, _):
            with QuicClient(port) as peer:
                peer.open(b"\0\4\0", uni=True)
                stream = peer.request(b"/stream/gated")
                peer.read_until(stream, b"data: first\n\n")
                ctrl = control_stream(peer)
                start = time.monotonic()
                proc.terminate()
                assert peer.read_frame(ctrl) == (7, b"\x04")
                if stalled:
                    assert proc.wait(timeout=4) == 0
                    assert 1.8 <= time.monotonic() - start < 4
                    return

                # Deliberately try a request at the advertised cutoff. Keep
                # stream zero gated beyond the former fixed 200 ms drain.
                peer.request(b"/late")
                until = time.monotonic() + .4
                while time.monotonic() < until:
                    assert proc.poll() is None
                    peer.pump()
                backend.release_tail.set()
                assert b"data: second\n\n" in peer.read_all(stream)
        assert not late_request.is_set(), "request beyond GOAWAY reached the origin"
    finally:
        backend.release_tail.set()
        backend.shutdown()
        backend.server_close()


if __name__ == "__main__":
    binary = str(Path(sys.argv[1]).resolve())
    drain(binary, stalled=False)
    drain(binary, stalled=True)
    print("PASS HTTP/3 GOAWAY, admission cutoff, gated SSE FIN, shutdown deadline", flush=True)
