"""Loopback-only HTTP/3 test peer using the same system OpenSSL as curl."""
import ctypes as ct
import ctypes.util
import json
import socket
import time
from contextlib import ExitStack


def varint(value):
    for size, tag in ((1, 0), (2, 1), (4, 2), (8, 3)):
        bits = 8 * size - 2
        if 0 <= value < 1 << bits:
            return (tag << bits | value).to_bytes(size, 'big')
    raise ValueError('invalid QUIC integer')


def frame(kind, payload):
    return varint(kind) + varint(len(payload)) + payload


def parse_frames(data):
    def take_integer(pos):
        assert pos < len(data)
        width = 1 << (data[pos] >> 6)
        assert pos + width <= len(data)
        value = int.from_bytes(data[pos:pos + width], 'big') & ((1 << (8 * width - 2)) - 1)
        return value, pos + width

    cursor = 0
    while cursor < len(data):
        kind, cursor = take_integer(cursor)
        size, cursor = take_integer(cursor)
        assert cursor + size <= len(data)
        yield kind, data[cursor:cursor + size]
        cursor += size


def literal(name, value):
    # Fixture-only, non-Huffman, short strings using no dynamic table.
    assert len(name) < 135 and len(value) < 127
    prefix = bytes([0x20 + len(name)]) if len(name) < 7 else bytes([0x27, len(name) - 7])
    return prefix + name + bytes([len(value)]) + value


class QuicClient(ExitStack):
    def __init__(self, port):
        super().__init__()
        lib = ct.CDLL(ctypes.util.find_library('ssl') or 'libssl.so.3')
        ptr, integer, size, u64 = ct.c_void_p, ct.c_int, ct.c_size_t, ct.c_uint64
        for name, result, *args in [
            ('OSSL_QUIC_client_method', ptr), ('SSL_CTX_new', ptr, ptr),
            ('SSL_CTX_free', None, ptr), ('SSL_new', ptr, ptr), ('SSL_free', None, ptr),
            ('BIO_new_dgram', ptr, integer, integer), ('SSL_set_bio', None, ptr, ptr, ptr),
            ('BIO_ADDR_new', ptr), ('BIO_ADDR_free', None, ptr),
            ('BIO_ADDR_rawmake', integer, ptr, integer, ptr, size, ct.c_ushort),
            ('SSL_set1_initial_peer_addr', integer, ptr, ptr),
            ('SSL_set_alpn_protos', integer, ptr, ptr, ct.c_uint),
            ('SSL_set_default_stream_mode', integer, ptr, ct.c_uint),
            ('SSL_set_blocking_mode', integer, ptr, integer), ('SSL_connect', integer, ptr),
            ('SSL_get_error', integer, ptr, integer), ('SSL_handle_events', integer, ptr),
            ('SSL_new_stream', ptr, ptr, u64), ('SSL_stream_conclude', integer, ptr, u64),
            ('SSL_stream_reset', integer, ptr, ptr, size), ('SSL_read', integer, ptr, ptr, integer),
            ('SSL_write', integer, ptr, ptr, integer),
        ]:
            fn = getattr(lib, name)
            fn.restype, fn.argtypes = result, args
        self.lib = lib
        try:
            sock = self.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sock.setblocking(False)
            ctx = lib.SSL_CTX_new(lib.OSSL_QUIC_client_method())
            assert ctx
            self.callback(lib.SSL_CTX_free, ctx)
            self.conn = conn = lib.SSL_new(ctx)
            assert conn
            self.callback(lib.SSL_free, conn)
            bio = lib.BIO_new_dgram(sock.fileno(), 0)
            assert bio
            lib.SSL_set_bio(conn, bio, bio)
            addr = lib.BIO_ADDR_new()
            assert addr
            self.callback(lib.BIO_ADDR_free, addr)
            assert lib.BIO_ADDR_rawmake(addr, socket.AF_INET, socket.inet_aton('127.0.0.1'), 4, socket.htons(port))
            assert lib.SSL_set1_initial_peer_addr(conn, addr)
            assert lib.SSL_set_default_stream_mode(conn, 0)
            assert lib.SSL_set_alpn_protos(conn, b'\x02h3', 3) == 0
            assert lib.SSL_set_blocking_mode(conn, 0)
            self.call(lib.SSL_connect, conn)
            self.streams = set()
            self.callback(self.free_streams)
        except BaseException:
            self.close()
            raise

    def free_streams(self):
        for stream in self.streams:
            self.lib.SSL_free(stream)

    def call(self, fn, stream, *args):
        deadline = time.monotonic() + 5
        while True:
            rc = fn(stream, *args)
            if rc > 0:
                return rc
            error = self.lib.SSL_get_error(stream, rc)
            assert error in (2, 3), (fn.__name__, error)
            assert time.monotonic() < deadline, fn.__name__
            self.pump()

    def pump(self):
        assert self.lib.SSL_handle_events(self.conn)
        time.sleep(0.002)

    def open(self, data, uni=False, finish=False):
        stream = self.lib.SSL_new_stream(self.conn, int(uni))
        assert stream
        self.streams.add(stream)
        assert self.call(self.lib.SSL_write, stream, data, len(data)) == len(data)
        if finish:
            assert self.lib.SSL_stream_conclude(stream, 0)
        return stream

    def request(self, path, finish=True, headers=()):
        # Static GET and https, literal authority and path with static name references.
        block = b'\0\0\xd1\xd7\x50\x09localhost\x51' + bytes([len(path)]) + path
        assert len(path) < 127
        for name, value in headers:
            block += literal(name, value)
        return self.open(frame(1, block), finish=finish)

    def post_json(self, path, payload, headers=()):
        body = json.dumps(payload).encode()
        assert len(path) < 127
        fields = b'\0\0\xd4\xd7\x50\x09localhost\x51' + bytes([len(path)]) + path
        fields += literal(b'content-type', b'application/json')
        fields += literal(b'content-length', str(len(body)).encode())
        for name, value in headers:
            fields += literal(name, value)
        return self.open(frame(1, fields) + frame(0, body), finish=True)

    def read_frame(self, stream, limit=65536):
        """Read one complete frame, preserving all following bytes in OpenSSL."""
        def read_exact(count):
            data = bytearray()
            while len(data) < count:
                buf = ct.create_string_buffer(min(4096, count - len(data)))
                n = self.call(self.lib.SSL_read, stream, buf, len(buf))
                data.extend(buf.raw[:n])
            return bytes(data)

        def number():
            first = read_exact(1)
            width = 1 << (first[0] >> 6)
            return int.from_bytes(first + read_exact(width - 1), 'big') & ((1 << (8 * width - 2)) - 1)

        kind, size = number(), number()
        assert size <= limit, (kind, size)
        return kind, read_exact(size)

    def read_until(self, stream, marker):
        data = bytearray()
        buf = ct.create_string_buffer(4096)
        while marker not in data:
            count = self.call(self.lib.SSL_read, stream, buf, len(buf))
            data.extend(buf.raw[:count])
            assert len(data) <= 65536
        return data

    def read_all(self, stream, limit=65536):
        """Drain through peer FIN. A stream reset is never a successful EOF."""
        buf = ct.create_string_buffer(4096)
        deadline = time.monotonic() + 5
        data = bytearray()
        while time.monotonic() < deadline:
            rc = self.lib.SSL_read(stream, buf, len(buf))
            if rc > 0:
                data.extend(buf.raw[:rc])
                assert len(data) <= limit
                continue
            error = self.lib.SSL_get_error(stream, rc)
            if error == 6:  # SSL_ERROR_ZERO_RETURN
                self.streams.remove(stream)
                self.lib.SSL_free(stream)
                return bytes(data)
            assert error in (2, 3), ("response stream", error, data[:128])
            self.pump()
        raise TimeoutError("missing HTTP/3 FIN")

    def cancel(self, stream, reset=False):
        if reset:
            code = ct.c_uint64(0x10c)
            assert self.lib.SSL_stream_reset(stream, ct.byref(code), ct.sizeof(code))
        # Freeing the unread receive side sends STOP_SENDING.
        self.streams.remove(stream)
        self.lib.SSL_free(stream)
        self.pump()
