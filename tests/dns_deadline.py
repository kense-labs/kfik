"""Check dial deadlines with a deliberately delayed resolver result on loopback."""

import argparse
import http.client
import http.server
import json
import os
import shlex
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


RESOLVER_FIXTURE = r"""
#define _POSIX_C_SOURCE 200809L
#ifdef __APPLE__
#define _DARWIN_C_SOURCE
#else
#define _GNU_SOURCE
#endif
#include <dlfcn.h>
#include <errno.h>
#include <netdb.h>
#include <string.h>
#include <time.h>

typedef int (*resolver_fn)(const char *, const char *, const struct addrinfo *, struct addrinfo **);

#ifdef __APPLE__
static int fixture_getaddrinfo(const char *node, const char *service,
                              const struct addrinfo *hints, struct addrinfo **result);
__attribute__((used, section("__DATA,__interpose"))) static const struct {
    const void *replacement;
    const void *original;
} resolver_override = {(const void *)fixture_getaddrinfo, (const void *)getaddrinfo};
#else
#define fixture_getaddrinfo getaddrinfo
#endif

int fixture_getaddrinfo(const char *node, const char *service,
                        const struct addrinfo *hints, struct addrinfo **result) {
    if (node && strcmp(node, "slow-resolver.test") == 0) {
        struct timespec delay = {0, 650000000};
        while (nanosleep(&delay, &delay) != 0 && errno == EINTR) {}
        node = "127.0.0.1";
    } else if (node && strcmp(node, "quick-resolver.test") == 0) {
        node = "127.0.0.1";
    } else if (node && strcmp(node, "missing-resolver.test") == 0) {
        return EAI_NONAME;
    }
#ifdef __APPLE__
    return getaddrinfo(node, service, hints, result);
#else
    resolver_fn lookup = (resolver_fn)dlsym(RTLD_NEXT, "getaddrinfo");
    return lookup ? lookup(node, service, hints, result) : EAI_SYSTEM;
#endif
}
"""

CASES = {
    "/connect": ("slow-resolver.test", "90ms", "2s"),
    "/first": ("slow-resolver.test", "2s", "130ms"),
    "/quick": ("quick-resolver.test", "2s", "2s"),
    "/numeric": ("127.0.0.1", "2s", "2s"),
    "/missing": ("missing-resolver.test", "2s", "2s"),
}


class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.paths.append(self.path)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"OK")

    def log_message(self, *_args):
        pass


def resolver_environment(tmp):
    is_macos = sys.platform == "darwin"
    fixture = tmp / "resolver.c"
    fixture.write_text(RESOLVER_FIXTURE)
    library = tmp / ("resolver.dylib" if is_macos else "resolver.so")
    flags = ["-dynamiclib"] if is_macos else ["-shared", "-fPIC"]
    libraries = [] if is_macos else ["-ldl"]
    compiler = shlex.split(os.environ.get("CC", "cc"))
    subprocess.run([*compiler, *flags, str(fixture), "-o", str(library), *libraries], check=True)
    variable = "DYLD_INSERT_LIBRARIES" if is_macos else "LD_PRELOAD"
    return {**os.environ, variable: str(library)}


def probe(binary, origin, tmp, env):
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        proxy_port = reserved.getsockname()[1]
    text = f'mode {{ kind = "standalone" }}\nentrypoints "web" {{ address = "127.0.0.1:{proxy_port}" }}\n'
    for path, (host, connect, request) in CASES.items():
        name = path[1:]
        text += f'''
services "{name}" {{
    load_balancer {{
        servers = [{{ url = "http://{host}:{origin.server_port}" }}]
        connect_timeout = "{connect}"
        request_timeout = "{request}"
    }}
}}
routers "{name}" {{ rule = "Path(`{path}`)" service = "{name}" }}
'''
    config = tmp / "gateway.acl"
    config.write_text(text)
    results = {}
    with subprocess.Popen([binary, "--config", str(config)], env=env, cwd=tmp,
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as child:
        try:
            deadline = time.monotonic() + 5
            while True:
                if child.poll() is not None:
                    raise RuntimeError(child.stderr.read().decode())
                try:
                    socket.create_connection(("127.0.0.1", proxy_port), timeout=0.1).close()
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.01)
            for path in CASES:
                conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=3)
                started = time.monotonic()
                try:
                    conn.request("GET", path)
                    with conn.getresponse() as response:
                        body = response.read().decode()
                        elapsed = (time.monotonic() - started) * 1000
                        results[path] = {"status": response.status, "elapsed_ms": round(elapsed, 1), "body": body}
                finally:
                    conn.close()
            # Give the timed-out resolver call time to finish and detect any late dial.
            time.sleep(0.7)
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
    return {"requests": results, "origin_paths": origin.paths}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gateway", type=lambda arg: str(Path(arg).resolve()))
    parser.add_argument("--observe", action="store_true", help="record baseline results without enforcing deadlines")
    parser.add_argument("--system-resolver", action="store_true", help="use a preconfigured loopback DNS fixture")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kgw-dns-") as temp, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Origin) as origin:
        tmp = Path(temp)
        env = os.environ if args.system_resolver else resolver_environment(tmp)
        origin.paths = []
        thread = threading.Thread(target=origin.serve_forever, daemon=True)
        thread.start()
        try:
            evidence = probe(args.gateway, origin, tmp, env)
        finally:
            origin.shutdown()
            thread.join()
    print(json.dumps(evidence, indent=2))
    results = evidence["requests"]
    assert all(results[path]["status"] == 200 and results[path]["body"] == "OK"
               for path in ("/quick", "/numeric")), evidence
    if not args.observe:
        assert results["/first"]["status"] == 504 and 105 <= results["/first"]["elapsed_ms"] < 450, evidence
        assert results["/connect"]["status"] == 200 and results["/connect"]["body"] == "OK", evidence
        assert 600 <= results["/connect"]["elapsed_ms"] < 1500, evidence
        assert results["/missing"]["status"] == 503, evidence
        assert origin.paths == ["/connect", "/quick", "/numeric"], evidence


if __name__ == "__main__":
    main()
