"""Check live Docker and Kubernetes listener creation, rollback and withdrawal."""
from contextlib import ExitStack, closing
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
import json
from pathlib import Path
import socket
from socketserver import ThreadingTCPServer, ThreadingUDPServer, UnixStreamServer
import subprocess
import sys
import tempfile
from threading import Event, Thread
from urllib.parse import urlsplit, parse_qs

from docker_unix_contract import Engine
from kubernetes_credentials import kube_environment
from listener_reload import (free_port, start_server, request, wait_for, tcp_listening, tcp_reply,
                             udp_reply, udp_closed, TcpHandler, UdpHandler, expect_tcp_closed)


def launch(stack, binary, acl, env=None):
    child = subprocess.Popen([binary, "--config", acl], cwd=acl.parent, env=env)
    def stop():
        child.terminate()
        try:
            child.wait(timeout=6)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
            raise
    stack.callback(stop)


def docker(stack, binary, folder, web, tcp, udp, target, datagrams):
    sock = folder / "engine.sock"
    engine = stack.enter_context(UnixStreamServer(str(sock), Engine))
    engine.snapshot = 200, b"[]", Event()
    worker = Thread(target=engine.serve_forever, args=(0.05,), daemon=True)
    worker.start()
    stack.callback(worker.join)
    stack.callback(engine.shutdown)
    config = folder / "docker.acl"
    config.write_text(f'''
entrypoints "web" {{ address = "127.0.0.1:{web}" }}
providers {{ docker {{ host = "{sock}" label_prefix = "test" poll_interval_secs = 1 }} }}
''')
    launch(stack, binary, config)
    wait_for(lambda: request(web, "/") == 404, "Docker startup")

    def container(proto, port, backend):
        labels = {"test.enable": "true", "test.protocol": proto, "test.service.port": str(backend),
                  "test.entrypoint.address": f"127.0.0.1:{port}"}
        nets = {"zulu": {"IPAddress": "127.0.0.2"}, "alpha": {"IPAddress": "127.0.0.1"}}
        return {"Id": proto, "Names": ["/" + proto + "-fixture"], "Labels": labels,
                "NetworkSettings": {"Networks": nets}}

    def publish(*items):
        sent = Event()
        engine.snapshot = 200, json.dumps(items).encode(), sent
        assert sent.wait(5), "Docker polling stopped"

    stream, packet = container("tcp", tcp, target), container("udp", udp, datagrams)
    # Hold the TCP port for a complete polling cycle. Neither listener may
    # activate until the whole snapshot can bind, even with an identical poll.
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", tcp))
        busy.listen()
        publish(packet, stream)
        publish(packet, stream)
        assert udp_closed(udp) and request(web, "/") == 404
    wait_for(lambda: tcp_listening(tcp), "Docker TCP listener never opened")
    client = stack.enter_context(socket.create_connection(("127.0.0.1", tcp), timeout=2))
    assert tcp_reply(client)
    dgram = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
    dgram.settimeout(0.5)
    first = wait_for(lambda: udp_reply(dgram, udp), "Docker UDP echo failed")
    assert first[0] == b"live"
    blocked = stack.enter_context(socket.socket())
    blocked.bind(("127.0.0.1", 0))
    blocked.listen()
    publish(container("tcp", blocked.getsockname()[1], target))
    publish(stream, packet)
    assert tcp_reply(client) and udp_reply(dgram, udp) == first
    broken = container("tcp", tcp, target)
    del broken["Labels"]["test.entrypoint.address"]
    publish(broken)
    publish(packet, stream)
    assert tcp_reply(client) and udp_reply(dgram, udp) == first
    publish()
    wait_for(lambda: not tcp_listening(tcp) and udp_closed(udp), "Docker withdrawal")
    expect_tcp_closed(client)
    assert request(web, "/") == 404
    print("PASS Docker TCP/UDP discovery, bind rollback, invalid labels, session continuity and withdrawal")


class API(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        selector = query.get("labelSelector", [""])[0]
        token = query.get("continue", [""])[0]
        mode, seen = self.server.state
        self.server.observed.add((url.path, selector, token, self.headers.get("Authorization")))
        items, meta = [], {}
        if url.path.endswith("/ingresses"):
            if not token:
                meta["continue"] = "offset=1+/end"
            elif mode != "empty":
                annotation = {"kgateway.io/protocol": "tcp", "kgateway.io/listen": self.server.address,
                              "kgateway.io/request-timeout": "2s"}
                service = dict(name="stream", port={"number": 80})
                route = dict(path="/", backend={"service": service})
                items.append(dict(metadata=dict(namespace="default", name="stream", annotations=annotation),
                                  spec=dict(rules=[dict(http=dict(paths=[route]))])))
        elif url.path.endswith("/configmaps"):
            if mode != "empty":
                rule = "PathPrefix(`/fixture`)"
                routes = [dict(match=rule, priority=8, middlewares=[{"name": "cors"}],
                               services=[dict(name="one", port=80, strategy="weighted", weight=3),
                                         dict(name="two", port=81, weight=1)]),
                          dict(match="Path(`/solo`)", middlewares=[{"name": "cors"}], services=[dict(name="single")])]
                if mode == "invalid":
                    routes[0]["services"][1]["port"] = 65536
                document = json.dumps(dict(name="fixture", namespace="default",
                                           spec=dict(entrypoints=["web"], routes=routes)))
                items.append(dict(metadata=dict(namespace="default", name="routes"), data=dict(spec=document)))
        else:
            self.send_error(404)
            return
        data = json.dumps(dict(metadata=meta, items=items)).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        if selector.startswith("a3s-") or (mode == "invalid" and url.path.endswith("/configmaps")):
            seen.set()

    def log_message(self, *_):
        pass


def kube(stack, binary, folder, web, tcp, target):
    api = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), API))
    api.state, api.observed, api.address = ("empty", Event()), set(), f"127.0.0.1:{tcp}"
    thread = Thread(target=api.serve_forever, args=(0.05,), daemon=True)
    thread.start()
    stack.callback(thread.join)
    stack.callback(api.shutdown)
    cfg = folder / "kube.acl"
    cfg.write_text(f'''
entrypoints "web" {{ address = "127.0.0.1:{web}" }}
services "default-stream" {{ load_balancer {{ servers = [{{ url = "tcp://127.0.0.1:{target}" }}] }} }}
middlewares "cors" {{ kind = "cors" allow_origin = "https://example.org" }}
providers {{ kubernetes {{ namespace = "default" ingress_route_crd = true label_selector = "app=echo" watch_interval_secs = 1 }} }}
''')
    launch(stack, binary, cfg, kube_environment(api, folder, {"token": "test-only"}))
    wait_for(lambda: request(web, "/") == 404, "Kubernetes startup")

    def publish(mode):
        done = Event()
        api.state = mode, done
        assert done.wait(5), mode

    def options(path):
        with closing(HTTPConnection("127.0.0.1", web, timeout=2)) as conn:
            conn.request("OPTIONS", path)
            reply = conn.getresponse()
            reply.read()
            if reply.status == 204:
                assert reply.getheader("Access-Control-Allow-Origin") == "https://example.org"
            return reply.status

    publish("live")
    wait_for(lambda: options("/fixture") == options("/solo") == 204, "ConfigMap routes")
    wait_for(lambda: tcp_listening(tcp), "Kubernetes TCP listener never opened")
    client = stack.enter_context(socket.create_connection(("127.0.0.1", tcp), timeout=2))
    assert tcp_reply(client)
    publish("invalid")
    publish("live")
    assert tcp_reply(client) and options("/solo") == 204
    publish("empty")
    wait_for(lambda: not tcp_listening(tcp) and options("/solo") == 404, "Kubernetes withdrawal")
    expect_tcp_closed(client)
    assert ("/apis/networking.k8s.io/v1/namespaces/default/ingresses", "app=echo",
            "offset=1+/end", "Bearer test-only") in api.observed
    for prefix in ("kgateway.io", "a3s-gateway.io"):
        assert ("/api/v1/namespaces/default/configmaps", prefix + "/type=ingressroute",
                "", "Bearer test-only") in api.observed
    print("PASS Kubernetes pagination, ConfigMap routing, TCP discovery, invalid update and withdrawal")


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve()
    for kind in sys.argv[2:] or ("docker", "kube"):
        with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
            origin = start_server(stack, ThreadingTCPServer, TcpHandler)
            web = free_port(socket.SOCK_STREAM)
            tcp = free_port(socket.SOCK_STREAM)
            while web == tcp:
                tcp = free_port(socket.SOCK_STREAM)
            if kind == "docker":
                packets = start_server(stack, ThreadingUDPServer, UdpHandler, b"live")
                docker(stack, binary, Path(tmp), web, tcp, free_port(socket.SOCK_DGRAM), origin, packets)
            else:
                kube(stack, binary, Path(tmp), web, tcp, origin)
