"""Run from the macOS checkout with both OrbStack test machines running."""
import argparse
import ipaddress
import subprocess
import sys


def machine(name, *args):
    return ["orb", "run", "-m", name, *args]


def address(name):
    addresses = subprocess.check_output(machine(name, "hostname", "-I"), text=True)
    return next(str(ip) for ip in map(ipaddress.ip_address, addresses.split()) if ip.version == 4)


# The client and origin share a VM. Both legs must cross the VM boundary.
CLIENT = r'''
import http.client, http.server, secrets, sys, threading
class Origin(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass
    def do_POST(self):
        if self.client_address[0] != sys.argv[2]:
            self.send_error(403)
            return
        data = self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
with http.server.ThreadingHTTPServer((sys.argv[1], 0), Origin) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(server.server_port, flush=True)
    conn = http.client.HTTPConnection(sys.argv[2], int(input()), timeout=10)
    for n in range(100):
        body = secrets.token_bytes(32 if n % 2 else 262144)
        conn.request("POST", "/echo", body)
        response = conn.getresponse()
        if response.status != 200 or response.read() != body:
            raise RuntimeError(f"request {n} failed")
    conn.close()
    server.shutdown()
'''

PROXY = r'''
import pathlib, socket, subprocess, sys, tempfile, time
addr, origin, upstream, candidate = sys.argv[1:]
with socket.socket() as reserve:
    reserve.bind((addr, 0))
    port = reserve.getsockname()[1]
with tempfile.TemporaryDirectory() as tmp:
    acl = pathlib.Path(tmp) / "gateway.acl"
    acl.write_text(f"""
entrypoints "http" {{ address = "{addr}:{port}" }}
services "echo" {{
  load_balancer {{
    servers = [{{ url = "http://{origin}:{upstream}" }}]
  }}
}}
routers "echo" {{
  rule = "Path(`/echo`)"
  service = "echo"
}}
""")
    binary = pathlib.Path.home() / candidate
    proc = subprocess.Popen([binary, "--config", acl], stdout=sys.stderr)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("proxy stopped")
            try:
                socket.create_connection((addr, port), timeout=.2).close()
                break
            except OSError:
                time.sleep(.05)
        else:
            raise RuntimeError("proxy startup timeout")
        print(port, flush=True)
        sys.stdin.readline()
    finally:
        proc.terminate()
        proc.wait(timeout=10)
'''


def start(name, program, *args):
    return subprocess.Popen(machine(name, "python3", "-c", program, *args),
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def verify(proxy, peer, binary):
    front, back = address(proxy), address(peer)
    with start(peer, CLIENT, back, front) as client:
        upstream = str(int(client.stdout.readline()))
        with start(proxy, PROXY, front, back, upstream, binary) as gateway:
            port = int(gateway.stdout.readline())
            client.communicate(f"{port}\n", timeout=60)
            gateway.communicate("\n", timeout=15)
            if client.returncode or gateway.returncode:
                raise RuntimeError((client.returncode, gateway.returncode))
    print(f"PASS {peer} -> {proxy} -> {peer}: 100/100 HTTP POST echoes")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("machines", nargs="*")
    parser.add_argument("--binary", default="kgateway-klang/build/kgateway",
                        help="path relative to the home directory on both VMs")
    args = parser.parse_args()
    names = args.machines or ["kfik-arm64", "kfik-amd64"]
    if len(names) != 2 or names[0] == names[1]:
        sys.exit("Pass two distinct OrbStack machine names")
    for name in names:
        subprocess.run(machine(name, "sh", "-ec",
                               'cd "$HOME"; sha256sum "$1"; "$1" --version',
                               "verify", args.binary), check=True)
    verify(*names, args.binary)
    verify(*reversed(names), args.binary)
