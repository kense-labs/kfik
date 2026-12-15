#!/usr/bin/env python3
"""Check kubeconfig credential selection through the gateway's Kubernetes activation probe."""

import argparse
import datetime as dt
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit


class KubernetesAPI(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests.append((urlsplit(self.path).path, self.headers.get("Authorization")))
        if urlsplit(self.path).path.endswith("/scale"):
            response = {"apiVersion": "autoscaling/v1", "kind": "Scale",
                        "metadata": {"name": "api", "namespace": "default", "resourceVersion": "1"},
                        "spec": {"replicas": 0}, "status": {"replicas": 0}}
        else:
            response = {"kind": "IngressList", "apiVersion": "networking.k8s.io/v1",
                        "metadata": {"resourceVersion": "1"}, "items": []}
        body = json.dumps(response).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class RecordedServer(ThreadingHTTPServer):
    def __init__(self):
        super().__init__(("127.0.0.1", 0), KubernetesAPI)
        self.requests = []
        self.connections = 0

    def get_request(self):
        connection = super().get_request()
        self.connections += 1
        return connection


def kube_environment(server, root, user, proxy=None, proxy_env=None):
    cluster = {"server": f"http://127.0.0.1:{server.server_port}"}
    if proxy is not None:
        cluster["proxy-url"] = f"{proxy}://127.0.0.1:{server.server_port}"
    kubeconfig = root / "kubeconfig.json"
    kubeconfig.write_text(json.dumps({
        "apiVersion": "v1", "kind": "Config", "current-context": "fixture",
        "contexts": [{"name": "fixture", "context": {"cluster": "local", "user": "test"}}],
        "clusters": [{"name": "local", "cluster": cluster}],
        "users": [{"name": "test", "user": user}],
    }))
    env = {key: value for key, value in os.environ.items()
           if key.lower() not in {"http_proxy", "https_proxy", "all_proxy"}
           and not key.startswith("KUBERNETES_SERVICE_")}
    env["KUBECONFIG"] = str(kubeconfig)
    env["KGW_GCP_DROP"] = "drop-me"
    env["KGW_GCP_KEEP"] = "keep-me"
    env.pop("KUBERNETES_EXEC_INFO", None)
    if proxy_env is not None:
        env[proxy_env] = f"http://127.0.0.1:{server.server_port}"
    return env


def check(binary, server, root, name, user, expected, proxy=None, proxy_env=None):
    env = kube_environment(server, root, user, proxy, proxy_env)
    server.requests.clear()
    server.connections = 0
    result = subprocess.run([binary, "validate", "--config", str(root / "gateway.acl")],
                            env=env, text=True, capture_output=True, timeout=8)
    if expected is None:
        assert result.returncode != 0 and server.connections == 0, (name, result, server.connections)
    else:
        assert result.returncode == 0, (name, result, server.requests)
        assert server.requests == [("/apis/networking.k8s.io/v1/namespaces/default/ingresses", expected)], (
            name, server.requests)
    print(f"PASS {name}", flush=True)


GCP_PLUGIN = r'''
import datetime as dt
import json
import os
from pathlib import Path
import sys

mode = sys.argv[1]
expiry = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)).isoformat()
if mode == "drop":
    assert "KGW_GCP_DROP" not in os.environ
    assert os.environ["KGW_GCP_KEEP"] == "keep-me"
    assert "KUBERNETES_EXEC_INFO" not in os.environ
if mode == "raw":
    sys.stdout.write("raw-command-token")
elif mode == "raw-newline":
    print("raw-command-token")
elif mode == "raw-invalid-utf8":
    sys.stdout.buffer.write(b"\xff")
elif mode == "invalid":
    print("not JSON")
elif mode == "regexp":
    record = json.loads(Path(sys.argv[2]).read_text())
    print(json.dumps({"record": [record], "expiry": expiry}))
elif mode == "live":
    descriptor = Path(sys.argv[2])
    status = descriptor.read_text()
    with descriptor.with_suffix(".calls").open("a") as log:
        log.write(status + "\n")
    if status == "fail":
        sys.exit(42)
    print(json.dumps({"credential": {"token": "rotated", "expiry": expiry}}))
else:
    print(json.dumps({
        "z_existing": {"token": "last-by-name"},
        "credential": {"token": "command-token", "expires": expiry, "token.with.dots": "bracket-token",
                       "state": "active"},
        "entries": [
            {"token": "first-index", "state": "archived", "tier": "test",
             "roles": ["blocked"], "nickname": "old", "aliases": []},
            {"token": "last-index", "state": "active", "ready": True, "tier": "prod",
             "roles": ["reader"], "nickname": "é猫",
             "aliases": [{"label": "production", "active": True}, {"label": "secondary"}]},
        ],
        "ordered": [{"weak": "fallback-token"}, {"strong": "preferred-token"}],
        "permitted_tiers": ["prod"], "blocked_tiers": ["test"],
        "permitted_roles": ["reader", "writer"], "blocked_roles": ["blocked"],
        "expiry_records": [{"region": "old", "expires": "not a timestamp"},
                           {"region": "new", "expires": expiry}],
        "active_regions": ["new"],
    }))
'''


def gcp_config(plugin, mode, **options):
    return {
        "cmd-path": sys.executable, "cmd-args": f"{plugin} {mode}",
        "token-key": "{.credential.token}", "expiry-key": "{.credential.expires}",
        **options,
    }


def gcp_user(config):
    return {"auth-provider": {"name": "gcp", "config": config}}


def wait_for(condition, gateway, timeout=8):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        assert gateway.poll() is None, gateway.stderr.read().decode()
        if condition():
            return
        time.sleep(0.02)
    raise AssertionError("Kubernetes fixture did not observe the expected credential transition")


def check_gcp_runtime(binary, server, root, plugin):
    # Both clients refresh an expiring GCP token at the beginning of its last minute.
    cache_expiry = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=64)).isoformat()
    descriptor = root / "live-state"
    calls = descriptor.with_suffix(".calls")
    descriptor.write_text("fail")
    config = gcp_config(plugin, "live", **{
        "cmd-args": f"{plugin} live {descriptor}", "access-token": "initial", "expiry": cache_expiry,
        "expiry-key": "{.credential.expiry}",
    })
    env = kube_environment(server, root, gcp_user(config))
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    gateway_config = root / "scale.acl"
    gateway_config.write_text(f'''mode {{ kind = "standalone" }}
entrypoints "web" {{ address = "127.0.0.1:{port}" }}
services "api" {{
  load_balancer {{ servers = [{{ url = "http://127.0.0.1:9" }}] }}
  scaling {{
    executor = "k8s"
    executor_timeout_secs = 2
    container_concurrency = 1
    min_replicas = 0
    max_replicas = 1
  }}
}}
''')
    server.requests.clear()
    endpoint = "/apis/apps/v1/namespaces/default/deployments/api/scale"
    with subprocess.Popen([binary, "--config", str(gateway_config), "--log-level", "error"],
                          cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as gateway:
        try:
            wait_for(lambda: (endpoint, "Bearer initial") in server.requests, gateway)
            wait_for(lambda: calls.exists() and "fail" in calls.read_text(), gateway)
            count = len(server.requests)
            time.sleep(0.3)
            assert len(server.requests) == count, server.requests
            atomic = descriptor.with_name("new-live-state")
            atomic.write_text("ready")
            atomic.replace(descriptor)
            wait_for(lambda: (endpoint, "Bearer rotated") in server.requests, gateway)
            rotated = server.requests.index((endpoint, "Bearer rotated"))
            wait_for(lambda: len(server.requests) >= rotated + 2, gateway)
            assert all(value == "Bearer rotated" for _, value in server.requests[rotated:]), server.requests
            assert calls.read_text().splitlines().count("ready") == 1, calls.read_text()
        finally:
            if gateway.poll() is None:
                gateway.terminate()
                try:
                    gateway.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    gateway.kill()
                    gateway.wait()
    print("PASS gcp-runtime-refresh-after-command-failure", flush=True)


def check_gcp_regex(case, root, plugin):
    fixture = root / "regexp.json"
    for label, function, text, pattern, matched in (
        ("unicode-category", "match", "é猫", r"\p{L}+", True),
        ("unicode-normalized-property", "match", "猫", r"\p{ S_c : H-an }", True),
        ("unicode-script-extension", "match", "ー", r"\p{scx=Hira}", True),
        ("unicode16-script", "match", "\U000105c0", r"\p{Todhri}", True),
        ("unicode-age", "match", "A", r"\p{Age=V1_1}", True),
        ("unicode-age-dot-translated", "match", "A", r"\p{Age=1.1}", False),
        ("unicode-property-value-inequality", "match", "A", r"\p{Script!=Han}", False),
        ("unicode-property-value-inequality-han", "match", "猫", r"\p{Script!=Han}", True),
        ("unicode-decimal", "match", "٣", r"\d", True),
        ("unicode-word", "match", "猫\u0301", r"\w+", True),
        ("unicode-whitespace", "search", "A\u2003B", r"\s", True),
        ("unicode-fold", "match", "K", r"(?i:k)", True),
        ("unicode-fold-negated", "match", "K", r"(?i:[^\p{Lu}])", False),
        ("anchor-alternative-end", "search", "pre-retired", "^active|retired$", True),
        ("anchor-alternative-start", "search", "pre-active", "^active|retired$", False),
        ("anchor-nested", "search", "pre-active", "^(?:active$|retired$)", False),
        ("anchor-multiline", "search", "old\nactive\nother", "(?m:^active$)", True),
        ("anchor-crlf", "search", "old\r\nactive\r\nother", "(?mR:^active$)", True),
        ("anchor-end-strict", "search", "active\n", "active$", False),
        ("anchor-absolute", "search", "active", r"\Aactive\z", True),
        ("word-boundary", "search", "pré élan ok", r"\bélan\b", True),
        ("word-boundary-ascii", "search", "élan", r"(?-u:\b)élan", False),
        ("word-boundary-half", "search", "élan!", r"élan\b{end-half}", True),
        ("class-intersection", "match", "é猫", r"[\p{L}&&[^\p{Greek}]]+", True),
        ("class-symmetric-difference", "match", "b", "[ab~~bc]", False),
        ("class-difference-repeat", "match", "bcdf", "[[a-z]--[aeiou]]{2,4}?", True),
        ("posix-class", "match", "٣", "[[:digit:]]", False),
        ("supplementary-literal", "match", "🙂🙂", r"\x{1f642}{2}", True),
        ("dot-excludes-cr-even-with-s", "match", "\r", "(?s:.)", False),
        ("dot-excludes-lf", "search", "\n", ".", False),
        ("extended-mode", "match", "ab", "(?x) a # comment\n b", True),
        ("named-group", "match", "é", r"(?P<team>\pL)", True),
        ("empty-repeat", "match", "", "(?:a?)*", True),
        ("reject-lookaround", "search", "active", "(?=active)", False),
        ("reject-backreference", "search", "aa", r"(a)\1", False),
        ("reject-invalid-range", "search", "a", "[z-a]", False),
        ("reject-invalid-unicode-property", "search", "a", r"\p{NoSuchProperty}", False),
        ("reject-invalid-utf8-byte-mode", "search", "z", r"(?-u:[^a])", False),
    ):
        fixture.write_text(json.dumps({"text": text, "pattern": pattern, "token": "regexp-token"}))
        expression = f"$.record[?{function}(@.text,@.pattern)].token"
        config = gcp_config(plugin, f"regexp {fixture}", **{"token-key": expression, "expiry-key": "$.expiry"})
        case(f"gcp-regexp-{label}", gcp_user(config), "Bearer regexp-token" if matched else None)


def run(binary):
    with tempfile.TemporaryDirectory(prefix="kgw-kube-credentials-") as tmp:
        root = Path(tmp)
        (root / "gateway.acl").write_text('''
mode { kind = "standalone" }
entrypoints "web" { address = "127.0.0.1:18080" }
providers { kubernetes { namespace = "default" watch_interval_secs = 2 } }
''')
        token_file = root / "token"
        token_file.write_text("file-token")
        plugin = root / "exec.py"
        plugin.write_text('''import json, os
request = json.loads(os.environ["KUBERNETES_EXEC_INFO"])
assert request["spec"]["interactive"] is False
print(json.dumps({"kind": "ExecCredential", "apiVersion": request["apiVersion"],
                  "status": {"token": "exec-token"}}))
''')
        gcp_plugin = root / "gcp.py"
        gcp_plugin.write_text(GCP_PLUGIN)
        exec_config = {"command": str(root / "unexpected-command"),
                       "apiVersion": "client.authentication.k8s.io/v1", "interactiveMode": "Never"}
        fallback = {"token": "inline-token", "tokenFile": str(token_file),
                    "username": "alice", "password": "fixture", "exec": exec_config}
        now = dt.datetime.now(dt.timezone.utc)
        fresh = (now + dt.timedelta(hours=1)).isoformat()
        stale = (now + dt.timedelta(seconds=10)).isoformat()

        with RecordedServer() as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                def case(name, user, expected, **options):
                    check(binary, server, root, name, user, expected, **options)

                case("inline-bearer", {"token": "inline-token"}, "Bearer inline-token")
                case("oidc-static-priority", {**fallback, "auth-provider": {
                    "name": "oidc", "config": {"id-token": "oidc.jwt.token"},
                }}, "Bearer oidc.jwt.token")
                case("gcp-static-priority", {**fallback, "auth-provider": {
                    "name": "gcp", "config": {"id-token": "gcp.jwt.token", "expiry": "unused"},
                }}, "Bearer gcp.jwt.token")
                case("gcp-fresh-cache", {**fallback, "auth-provider": {
                    "name": "gcp", "config": {"access-token": "cached-token", "expiry": fresh,
                                                "cmd-path": str(root / "unexpected-command")},
                }}, "Bearer cached-token")
                case("gcp-near-expiry", {**fallback, "auth-provider": {
                    "name": "gcp", "config": {"access-token": "near-expiry", "expiry": stale},
                }}, None)
                case("gcp-malformed-expiry", {**fallback, "auth-provider": {
                    "name": "gcp", "config": {"access-token": "cached-token", "expiry": "invalid"},
                }}, None)
                case("gcp-command", gcp_user(gcp_config(gcp_plugin, "json")), "Bearer command-token")
                case("gcp-command-drop-environment", gcp_user(gcp_config(gcp_plugin, "drop", **{
                    "cmd-drop-env": "KGW_GCP_DROP  KGW_GCP_MISSING",
                })), "Bearer command-token")
                case("gcp-command-stale-cache", gcp_user(gcp_config(gcp_plugin, "json", **{
                    "access-token": "stale-cache", "expiry": stale,
                })), "Bearer command-token")
                case("gcp-command-malformed-cache", gcp_user(gcp_config(gcp_plugin, "json", **{
                    "access-token": "stale-cache", "expiry": "malformed",
                })), None)
                case("gcp-command-quoted-key", gcp_user(gcp_config(gcp_plugin, "json", **{
                    "token-key": "$['credential']['token.with.dots']",
                })), "Bearer bracket-token")
                case("gcp-command-last-index", gcp_user(gcp_config(gcp_plugin, "json", **{
                    "token-key": "$.entries[-1].token",
                })), "Bearer last-index")
                case("gcp-command-reverse-slice", gcp_user(gcp_config(gcp_plugin, "json", **{
                    "token-key": "$.entries[::-1].token",
                })), "Bearer last-index")
                case("gcp-command-descendant", gcp_user(gcp_config(gcp_plugin, "json", **{
                    "token-key": "$..token",
                })), "Bearer command-token")
                case("gcp-command-union", gcp_user(gcp_config(gcp_plugin, "json", **{
                    "token-key": "$['absent','credential'].token",
                })), "Bearer command-token")
                case("gcp-command-filter", gcp_user(gcp_config(gcp_plugin, "json", **{
                    "token-key": "$.entries[?(@.state == $.credential.state && @.ready)].token",
                })), "Bearer last-index")
                case("gcp-command-invalid-filter", gcp_user(gcp_config(gcp_plugin, "json", **{
                    "token-key": "$.entries[?@.state == invalid,0].token",
                })), None)
                for name, expression, token in (
                    ("union-order", "$.ordered[*]['strong','weak']", "preferred-token"),
                    ("predicate-results", "$.entries[?@.aliases[*].label].token", "last-index"),
                    ("length", "$.entries[?length(@.nickname) == 2].token", "last-index"),
                    ("count", "$.entries[?count(@.aliases[*].label) == 2].token", "last-index"),
                    ("empty-count", "$.entries[?count(@.aliases[?@.active]) == 0].token", "first-index"),
                    ("nested-value", "$.entries[?value(@.aliases[?@.active].label) == 'production'].token",
                     "last-index"),
                    ("search", "$.entries[?search(@.state, 'tiv')].token", "last-index"),
                    ("match", "$.entries[?match(@.nickname, 'é.')].token", "last-index"),
                    ("match-alternation", "$.entries[?match(@.state, 'a|active')].token", "last-index"),
                    ("anchored-search", "$.entries[?search(@.state, '^active$')].token", "last-index"),
                    ("anchored-search-partial", "$.entries[?search(@.state, '^tiv$')].token", None),
                    ("in", "$.entries[?in(@.tier, $.permitted_tiers)].token", "last-index"),
                    ("nin", "$.entries[?nin(@.tier, $.blocked_tiers)].token", "last-index"),
                    ("none-of", "$.entries[?none_of(@.roles, $.blocked_roles)].token", "last-index"),
                    ("any-of", "$.entries[?any_of(@.roles, $.permitted_roles)].token", "last-index"),
                    ("subset-of", "$.entries[?subset_of(@.roles, $.permitted_roles)].token", "last-index"),
                    ("invalid-regexp", "$.entries[?match(@.state, '[bad')].token", None),
                ):
                    case(f"gcp-command-{name}", gcp_user(gcp_config(gcp_plugin, "json", **{
                        "token-key": expression,
                    })), f"Bearer {token}" if token is not None else None)
                case("gcp-command-filtered-expiry", gcp_user(gcp_config(gcp_plugin, "json", **{
                    "expiry-key": "$.expiry_records[?in(@.region, $.active_regions)].expires",
                })), "Bearer command-token")
                case("gcp-command-missing-output-token", gcp_user(gcp_config(gcp_plugin, "json", **{
                    "token-key": "{.credential.missing}",
                })), None)
                case("gcp-command-invalid-output", gcp_user(gcp_config(gcp_plugin, "invalid")), None)
                for mode, expected in (("raw", "Bearer raw-command-token"), ("raw-newline", None), ("raw-invalid-utf8", None)):
                    config = gcp_config(gcp_plugin, mode)
                    config.pop("token-key")
                    config.pop("expiry-key")
                    case(f"gcp-command-{mode}", gcp_user(config), expected)
                case("oidc-missing-id-token", {**fallback, "auth-provider": {
                    "name": "oidc", "config": {"refresh-token": "unused"},
                }}, None)
                case("unknown-auth-provider", {**fallback, "auth-provider": {
                    "name": "unavailable", "config": {"id-token": "unused"},
                }}, None)
                case("invalid-bearer-header", {**fallback, "auth-provider": {
                    "name": "oidc", "config": {"id-token": "invalid\r\nX-Fixture: unsafe"},
                }}, None)
                case("basic-before-inline", fallback, "Basic YWxpY2U6Zml4dHVyZQ==")
                case("inline-before-token-file", {"token": "inline-token", "tokenFile": str(token_file)},
                     "Bearer inline-token")
                case("token-file-before-exec", {"tokenFile": str(token_file), "exec": exec_config}, "Bearer file-token")
                case("exec-credential", {"exec": {**exec_config, "command": sys.executable,
                                                    "args": [str(plugin)]}}, "Bearer exec-token")
                for scheme in ("http", "https", "socks5"):
                    case(f"explicit-{scheme}-proxy", fallback, None, proxy=scheme)
                for variable in ("HTTPS_PROXY", "https_proxy"):
                    case(f"environment-{variable}", fallback, None, proxy_env=variable)
                check_gcp_regex(case, root, gcp_plugin)
                check_gcp_runtime(binary, server, root, gcp_plugin)
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=lambda value: str(Path(value).resolve()))
    run(parser.parse_args().binary)
