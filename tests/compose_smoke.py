"""Exercise the standalone Compose configs on loopback without Docker."""
import contextlib
import http.client
import json
import os
from pathlib import Path
import socket
import socketserver
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer

from grpc_forwarding import read_exact

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'deploy'))
from demo import Chat, TCP, UDP


def wait_value(fn, expected, timeout=7):
    end = time.monotonic() + timeout
    last = None
    while time.monotonic() < end:
        try:
            last = fn()
            if last == expected:
                return
        except (OSError, http.client.HTTPException) as exc:
            last = exc
        time.sleep(.1)
    raise AssertionError((expected, last))


def request(port, path, body=None):
    con = http.client.HTTPConnection('127.0.0.1', port, timeout=2)
    try:
        con.request('GET' if body is None else 'POST', path, body,
                    {'Content-Type': 'application/json'})
        r = con.getresponse()
        data = r.read()
        if r.status != 200:
            raise AssertionError((r.status, data))
        return json.loads(data)
    finally:
        con.close()


def main():
    binary = str(Path(sys.argv[1]).resolve())
    with contextlib.ExitStack() as stack:
        tmp = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        ports = {}
        for orig, server, handler in ((18081, ThreadingHTTPServer, Chat),
                                       (18082, ThreadingHTTPServer, Chat),
                                       (19000, socketserver.ThreadingTCPServer, TCP),
                                       (19001, socketserver.UDPServer, UDP)):
            srv = stack.enter_context(server(('127.0.0.1', 0), handler))
            ports[orig] = srv.server_address[1]
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            stack.callback(srv.shutdown)
            if orig == 18081:
                primary = srv
        with contextlib.ExitStack() as reserve:
            for orig in (9455, 9443, 9444, 8080, 9000, 9001):
                s = reserve.enter_context(socket.socket(type=socket.SOCK_DGRAM if orig == 9001 else socket.SOCK_STREAM))
                s.bind(('127.0.0.1', 0))
                ports[orig] = s.getsockname()[1]
        env = os.environ.copy()
        for key in ('WITNESS_TOKEN', 'CONTROL_ADMIN_TOKEN', 'CONTROL_AUDITOR_TOKEN',
                    'GATEWAY_NODE_TOKEN', 'CONTROL_USAGE_TOKEN'):
            env[key] = 'local-' + key

        def start(port, *args):
            p = stack.enter_context(subprocess.Popen([binary, *args], env=env))
            stack.callback(p.terminate)
            wait_value(lambda: bool(request(ports[port], '/healthz')), True)
            print('PASS health', port)
        ctrl = json.loads((ROOT / 'deploy/control.json').read_text())
        ctrl.update(bind='127.0.0.1', port=ports[9443], state_db=str(tmp / 'control.sqlite'))
        ctrl['witness']['url'] = 'http://127.0.0.1:' + str(ports[9455])
        ctrl['replicas'][0]['node_api'] = f"http://127.0.0.1:{ports[9444]}/api/gateway"
        (tmp / 'ctrl.json').write_text(json.dumps(ctrl))
        acl = (ROOT / 'deploy/gateway.acl').read_text().replace('/var/lib/kfik/', str(tmp) + '/')
        for host in ('demo', 'control', '0.0.0.0'):
            acl = acl.replace(host + ':', '127.0.0.1:')
        for port, new in ports.items():
            acl = acl.replace(f':{port}', f':{new}')
        (tmp / 'gw.acl').write_text(acl)
        start(9455, 'witness', '--db', tmp / 'witness.sqlite', '--bind', '127.0.0.1',
              '--port', str(ports[9455]), '--token-env', 'WITNESS_TOKEN')
        start(9443, 'control', '--config', tmp / 'ctrl.json')
        start(8080, '--config', tmp / 'gw.acl')
        def chat():
            return request(ports[8080], '/v1/chat/completions',
                           '{"model":"qwen-2.5","messages":[{"role":"user","content":"demo"}]}')['backend']
        assert chat() == ports[18081]
        with contextlib.closing(sqlite3.connect(tmp / 'control.sqlite')) as db:
            wait_value(lambda: db.execute("SELECT COUNT(*) FROM usage_events WHERE source='/v1/usage' AND prompt_tokens=2 AND completion_tokens=1").fetchone()[0], 1)
        wait_value(lambda: int((tmp / 'usage/usage.offset').read_text()) > 0, True)
        print('PASS standalone usage event and spool advance')
        with socket.create_connection(('127.0.0.1', ports[9000]), timeout=2) as s:
            s.sendall(b'tcp')
            assert read_exact(s, 3) == b'tcp'
        with socket.socket(type=socket.SOCK_DGRAM) as s:
            s.settimeout(2)
            s.sendto(b'udp', ('127.0.0.1', ports[9001]))
            assert s.recv(3) == b'udp'
        print('PASS TCP and UDP')
        assert request(ports[8080], '/api/healthz')['backend'] == ports[18082]
        primary.shutdown()
        primary.server_close()
        time.sleep(3)
        assert chat() == ports[18082]
        print('PASS HTTP primary to fallback')


if __name__ == '__main__':
    main()
