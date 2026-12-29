#!/usr/bin/env python3
"""Live E2E RFC 6455 WebSocket fragmentation, extended lengths, PING/PONG, and CLOSE test."""
import base64
import hashlib
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("unexpected EOF")
        buf.extend(chunk)
    return bytes(buf)


def ws_encode_frame(opcode: int, payload: bytes, fin: bool = True, masked: bool = False) -> bytes:
    b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
    n = len(payload)
    mask_bit = 0x80 if masked else 0x00
    if n <= 125:
        hdr = bytes([b0, mask_bit | n])
    elif n <= 65535:
        hdr = bytes([b0, mask_bit | 126]) + struct.pack("!H", n)
    else:
        hdr = bytes([b0, mask_bit | 127]) + struct.pack("!Q", n)
    if masked:
        mkey = os.urandom(4)
        masked_payload = bytes(payload[i] ^ mkey[i & 3] for i in range(n))
        return hdr + mkey + masked_payload
    return hdr + payload


def ws_decode_frame(sock):
    b0, b1 = recv_exact(sock, 2)
    fin = (b0 & 0x80) != 0
    opcode = b0 & 0x0F
    masked = (b1 & 0x80) != 0
    plen = b1 & 0x7F
    if plen == 126:
        plen = struct.unpack("!H", recv_exact(sock, 2))[0]
    elif plen == 127:
        plen = struct.unpack("!Q", recv_exact(sock, 8))[0]
    mkey = recv_exact(sock, 4) if masked else None
    payload = recv_exact(sock, plen)
    if masked and mkey is not None:
        payload = bytes(payload[i] ^ mkey[i & 3] for i in range(plen))
    return fin, opcode, payload


def start_ws_echo_server():
    lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(8)
    port = lsock.getsockname()[1]
    stop = threading.Event()

    def handle_conn(conn):
        with conn:
            conn.settimeout(5.0)
            req = bytearray()
            while b"\r\n\r\n" not in req:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                req.extend(chunk)
            key = b""
            for line in bytes(req).split(b"\r\n"):
                if line.lower().startswith(b"sec-websocket-key:"):
                    key = line.split(b":", 1)[1].strip()
                    break
            accept = base64.b64encode(hashlib.sha1(key + WS_GUID).digest())
            conn.sendall(
                b"HTTP/1.1 101 Switching Protocols\r\n"
                b"Upgrade: websocket\r\n"
                b"Connection: Upgrade\r\n"
                b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n"
            )
            frag_op = None
            frag_buf = bytearray()
            while not stop.is_set():
                try:
                    fin, opcode, payload = ws_decode_frame(conn)
                except (EOFError, OSError):
                    return
                if opcode == 0x9:  # PING -> PONG
                    conn.sendall(ws_encode_frame(0xA, payload, fin=True, masked=False))
                elif opcode == 0x8:  # CLOSE
                    conn.sendall(ws_encode_frame(0x8, payload[:2] if len(payload) >= 2 else struct.pack("!H", 1000)))
                    return
                elif opcode in (0x1, 0x2):
                    if fin:
                        conn.sendall(ws_encode_frame(opcode, payload, fin=True, masked=False))
                    else:
                        frag_op = opcode
                        frag_buf = bytearray(payload)
                elif opcode == 0x0 and frag_op is not None:
                    frag_buf.extend(payload)
                    if fin:
                        conn.sendall(ws_encode_frame(frag_op, bytes(frag_buf), fin=True, masked=False))
                        frag_op = None
                        frag_buf.clear()

    def accept_loop():
        lsock.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = lsock.accept()
                threading.Thread(target=handle_conn, args=(conn,), daemon=True).start()
            except socket.timeout:
                continue
            except OSError:
                break

    t = threading.Thread(target=accept_loop, daemon=True)
    t.start()
    return port, stop, lsock


def wait_port(port: int, timeout: float = 10.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"gateway port {port} did not open")


def main():
    binary = Path(sys.argv[1]).resolve()
    up_port, stop_ev, lsock = start_ws_echo_server()
    gw_port = free_port()
    with tempfile.TemporaryDirectory() as tmp:
        cfg = Path(tmp) / "kfik.acl"
        cfg.write_text(
            f'''mode {{ kind = "standalone" }}
entrypoints "web" {{ address = "127.0.0.1:{gw_port}" }}
services "ws_svc" {{
  load_balancer {{ servers = [{{ url = "http://127.0.0.1:{up_port}" }}] }}
}}
routers "ws" {{
  entrypoints = ["web"]
  rule = "PathPrefix(`/ws`)"
  service = "ws_svc"
}}
'''
        )
        proc = subprocess.Popen(
            [str(binary), "--config", str(cfg)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            wait_port(gw_port)
            with socket.create_connection(("127.0.0.1", gw_port), timeout=5.0) as c:
                c.settimeout(5.0)
                ws_key = base64.b64encode(os.urandom(16)).decode()
                c.sendall(
                    (
                        f"GET /ws HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{gw_port}\r\n"
                        f"Upgrade: websocket\r\n"
                        f"Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Key: {ws_key}\r\n"
                        f"Sec-WebSocket-Version: 13\r\n\r\n"
                    ).encode()
                )
                resp = bytearray()
                while b"\r\n\r\n" not in resp:
                    resp.extend(recv_exact(c, 1))
                assert b"101 Switching Protocols" in resp, resp

                # 1. Small masked text frame (<126B)
                c.sendall(ws_encode_frame(0x1, b"hello-kfik-ws", fin=True, masked=True))
                fin, op, pl = ws_decode_frame(c)
                assert fin and op == 0x1 and pl == b"hello-kfik-ws", (fin, op, pl)

                # 2. Multi-frame fragmented text with interleaved PING -> PONG
                c.sendall(ws_encode_frame(0x1, b"frag-1:", fin=False, masked=True))
                c.sendall(ws_encode_frame(0x9, b"ping-mid-stream", fin=True, masked=True))
                fin, op, pl = ws_decode_frame(c)
                assert fin and op == 0xA and pl == b"ping-mid-stream", (fin, op, pl)
                c.sendall(ws_encode_frame(0x0, b"frag-2:", fin=False, masked=True))
                c.sendall(ws_encode_frame(0x0, b"frag-3", fin=True, masked=True))
                fin, op, pl = ws_decode_frame(c)
                assert fin and op == 0x1 and pl == b"frag-1:frag-2:frag-3", (fin, op, pl)

                # 3. 16-bit extended binary frame (4 KiB)
                med = bytes((i * 17) & 0xFF for i in range(4096))
                c.sendall(ws_encode_frame(0x2, med, fin=True, masked=True))
                fin, op, pl = ws_decode_frame(c)
                assert fin and op == 0x2 and pl == med, (fin, op, len(pl))

                # 4. 64-bit extended binary frame (70 KiB)
                big = bytes((i * 31 + 7) & 0xFF for i in range(70000))
                c.sendall(ws_encode_frame(0x2, big, fin=True, masked=True))
                fin, op, pl = ws_decode_frame(c)
                assert fin and op == 0x2 and pl == big, (fin, op, len(pl))

                # 5. Clean CLOSE (1000)
                c.sendall(ws_encode_frame(0x8, struct.pack("!H", 1000), fin=True, masked=True))
                fin, op, pl = ws_decode_frame(c)
                assert fin and op == 0x8 and struct.unpack("!H", pl[:2])[0] == 1000

            print("PASS websocket_fragment_and_ping_e2e: masked text, fragmentation, interleaved PING/PONG, 4KiB/70KiB extended frames, and CLOSE 1000 verified")
        finally:
            stop_ev.set()
            lsock.close()
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    main()
