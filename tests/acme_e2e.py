"""Exercise ACME on loopback, including signed requests, renewal and live TLS."""

import argparse
import base64
import contextlib
import datetime as dt
import hashlib
import http.client
import http.server
import ipaddress
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import NameOID


NAMES = ["app.example.test", "api.example.test"]
WELL_KNOWN = "/.well-known/acme-challenge/"


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def unb64(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def pem(value):
    return value.public_bytes(serialization.Encoding.PEM)


def sign(builder, root_key, days=90):
    now = dt.datetime.now(dt.timezone.utc)
    return (builder.serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(minutes=1))
            .not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()), False)
            .sign(root_key, hashes.SHA256()))


def subject(name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])


def names_extension(names):
    return x509.SubjectAlternativeName([x509.DNSName(name) for name in names])


class Fixture(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def url(self, path):
        return f"https://127.0.0.1:{self.server.server_port}{path}"

    def reply(self, status=200, body=b"", location=None):
        nonce = secrets.token_urlsafe(18)
        self.server.nonces.add(nonce)
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Replay-Nonce", nonce)
        self.send_header("Retry-After", "0")
        self.send_header("Content-Length", str(len(body)))
        if location:
            self.send_header("Location", self.url(location))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        assert self.path == "/nonce"
        self.reply(204)

    def do_GET(self):
        assert self.path == "/directory"
        self.reply(body={"newNonce": self.url("/nonce"), "newAccount": self.url("/account"),
                         "newOrder": self.url("/new-order")})

    def authenticate(self):
        assert self.headers["Content-Type"] == "application/jose+json"
        signed = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        protected = json.loads(unb64(signed["protected"]))
        assert protected["url"] == self.url(self.path) and protected["alg"] == "ES256", protected
        self.server.nonces.remove(protected["nonce"])
        if self.path == "/account":
            jwk = protected["jwk"]
            assert "kid" not in protected and jwk["crv"] == "P-256" and jwk["kty"] == "EC"
            if self.server.jwk:
                assert self.server.jwk == jwk, "ACME account changed across restart"
            self.server.jwk = jwk
        else:
            assert protected["kid"] == self.url("/kid") and "jwk" not in protected, protected
            jwk = self.server.jwk
        public = ec.EllipticCurvePublicNumbers(int.from_bytes(unb64(jwk["x"]), "big"),
                                               int.from_bytes(unb64(jwk["y"]), "big"), ec.SECP256R1()).public_key()
        signature = unb64(signed["signature"])
        assert len(signature) == 64
        signature = utils.encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
        public.verify(signature, f'{signed["protected"]}.{signed["payload"]}'.encode(), ec.ECDSA(hashes.SHA256()))
        return unb64(signed["payload"])

    def order(self):
        return {"status": "valid" if self.server.issued else ("ready" if all(self.server.authorized) else "pending"),
                "finalize": self.url("/finalize"), "authorizations": [self.url(f"/auth/{i}") for i in range(len(NAMES))],
                **({"certificate": self.url("/cert")} if self.server.issued else {})}

    def verify_http01(self, i):
        key_authorization = self.server.tokens[i] + "." + b64(hashlib.sha256(
            json.dumps(self.server.jwk, sort_keys=True, separators=(",", ":")).encode()).digest())
        conn = http.client.HTTPConnection("127.0.0.1", self.server.gateway_http, timeout=3)
        try:
            conn.request("GET", WELL_KNOWN + self.server.tokens[i], headers={"Host": NAMES[i]})
            with conn.getresponse() as response:
                assert response.status == 200 and response.getheader("Content-Type") == "text/plain", response.status
                assert response.read().decode() == key_authorization
        finally:
            conn.close()

    def do_POST(self):
        try:
            body = self.authenticate()
            if self.path == "/account":
                assert json.loads(body)["contact"] == ["mailto:ops@example.test"]
                if not self.server.bad_nonce_tested:
                    self.server.bad_nonce_tested = True
                    self.reply(400, {"type": "urn:ietf:params:acme:error:badNonce"})
                else:
                    self.reply(200, {"status": "valid"}, "/kid")
            elif self.path == "/new-order":
                assert json.loads(body)["identifiers"] == [{"type": "dns", "value": name} for name in NAMES]
                self.server.orders += 1
                self.server.tokens = [secrets.token_urlsafe(18) for _ in NAMES]
                self.server.authorized = [False] * len(NAMES)
                self.server.issued = None
                self.reply(201, self.order(), "/order")
            elif self.path.startswith("/auth/"):
                assert not body
                i = int(self.path.rsplit("/", 1)[1])
                self.reply(body={"status": "valid" if self.server.authorized[i] else "pending", "challenges": [
                    {"type": "http-01", "url": self.url(f"/challenge/{i}"), "token": self.server.tokens[i]}]})
            elif self.path.startswith("/challenge/"):
                assert json.loads(body) == {}
                i = int(self.path.rsplit("/", 1)[1])
                self.verify_http01(i)
                self.server.authorized[i] = True
                self.reply(body={"status": "valid"})
            elif self.path == "/order":
                assert not body
                self.reply(body=self.order())
            elif self.path == "/finalize":
                assert all(self.server.authorized)
                assert self.server.release.wait(8), "certificate issuance gate timed out"
                csr = x509.load_der_x509_csr(unb64(json.loads(body)["csr"]))
                assert csr.is_signature_valid
                assert csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value == names_extension(NAMES)
                self.server.issued = sign(x509.CertificateBuilder().subject_name(csr.subject).issuer_name(self.server.root.subject)
                                          .public_key(csr.public_key()).add_extension(names_extension(NAMES), not csr.subject), self.server.key)
                self.reply(body=self.order())
            elif self.path == "/cert":
                assert not body and self.server.issued is not None
                self.reply(body=pem(self.server.issued) + pem(self.server.root))
            else:
                raise AssertionError(self.path)
        except Exception as error:
            self.server.errors.append(repr(error))
            self.reply(400, {"error": "fixture assertion"})


def free_port():
    with socket.socket() as conn:
        conn.bind(("127.0.0.1", 0))
        return conn.getsockname()[1]


def wait_until(predicate, process, log, timeout=10):
    last_error = None
    limit = time.monotonic() + timeout
    while time.monotonic() < limit:
        if process.poll() is not None:
            raise AssertionError(log.read_text())
        try:
            result = predicate()
            if result:
                return result
        except (OSError, http.client.HTTPException) as exc:
            last_error = exc
        time.sleep(0.03)
    raise AssertionError(f"timeout, last connection error {last_error!r}\n{log.read_text()}")


def peer(ctx, port):
    conn = socket.create_connection(("127.0.0.1", port), timeout=3)
    return ctx.wrap_socket(conn, server_hostname=NAMES[0])


def peer_serial(ctx, port):
    with peer(ctx, port) as conn:
        return x509.load_der_x509_certificate(conn.getpeercert(True)).serial_number


def health(conn):
    conn.sendall(b"GET /healthz HTTP/1.1\r\nHost: app.example.test\r\n\r\n")
    reply = http.client.HTTPResponse(conn)
    reply.begin()
    assert reply.status == 200 and reply.read() == b'{"status":"ok"}'


@contextlib.contextmanager
def gateway(binary, acl, env, log):
    with log.open("w") as output, subprocess.Popen([binary, "--config", str(acl)], env=env, cwd=acl.parent,
                                                    stdout=output, stderr=subprocess.STDOUT) as process:
        try:
            yield process
        finally:
            process.terminate()
            try:
                process.wait(timeout=6)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()


def check(binary, path, ca, rust):
    certs = path / "acme"
    root_pem = path / "ca.pem"
    root_pem.write_bytes(pem(ca.root))
    authority_key = ec.generate_private_key(ec.SECP256R1())
    authority = sign(x509.CertificateBuilder().subject_name(subject("Local ACME test service")).issuer_name(ca.root.subject)
                     .public_key(authority_key.public_key()).add_extension(x509.SubjectAlternativeName([
                         x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False), ca.key)
    ca_pem, ca_private = path / "authority.pem", path / "authority.key"
    ca_pem.write_bytes(pem(authority))
    ca_private.write_bytes(authority_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    authority_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    authority_ctx.load_cert_chain(ca_pem, ca_private)
    ca.socket = authority_ctx.wrap_socket(ca.socket, server_side=True)
    ca.worker = threading.Thread(target=ca.serve_forever, daemon=True)
    ca.worker.start()
    bootstrap_key = ec.generate_private_key(ec.SECP256R1())
    bootstrap = sign(x509.CertificateBuilder().subject_name(subject(NAMES[0])).issuer_name(ca.root.subject)
                     .public_key(bootstrap_key.public_key()).add_extension(names_extension(NAMES), False), ca.key)
    bootstrap_pem, bootstrap_private = path / "bootstrap.pem", path / "bootstrap.key"
    bootstrap_pem.write_bytes(pem(bootstrap))
    bootstrap_private.write_bytes(bootstrap_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                              serialization.NoEncryption()))
    ca.gateway_http, tls = free_port(), free_port()
    while tls == ca.gateway_http:
        tls = free_port()
    config = f'''
entrypoints "http" {{ address = "127.0.0.1:{ca.gateway_http}" }}
entrypoints "https" {{
    address = "127.0.0.1:{tls}"
    tls {{
        cert_file = "{bootstrap_pem}"
        key_file = "{bootstrap_private}"
        min_version = "1.3"
        acme = true
        acme_email = "ops@example.test"
        acme_storage_path = "{certs}"
        acme_domains = ["{NAMES[0]}", "{NAMES[1]}"]
    }}
}}
services "unused" {{ load_balancer {{ servers = [{{ url = "http://127.0.0.1:1" }}] }} }}
routers "fallback" {{ rule = "PathPrefix(`/`)" service = "unused" }}
'''
    acl = path / "gateway.acl"
    acl.write_text(config)
    env = {**os.environ, "KGATEWAY_ACME_DIRECTORY": f"https://127.0.0.1:{ca.server_port}/directory",
           "KGATEWAY_ACME_CA_FILE": str(root_pem)}
    def validate():
        return subprocess.run([binary, "validate", "--config", str(acl)], env=env, capture_output=True, text=True)
    assert validate().returncode == 0 and certs.is_dir()
    account = certs / "account.key"
    assert not account.exists()
    account.write_bytes(b"invalid PKCS8")
    invalid = validate()
    assert invalid.returncode != 0 and "account key" in invalid.stderr, invalid
    account.unlink()
    json_config = path / "gateway.json"
    json_config.write_text(json.dumps({"entrypoints": {"https": {"address": f"127.0.0.1:{tls}", "tls": {
        "cert_file": str(bootstrap_pem), "key_file": str(bootstrap_private), "acme": True,
        "acme_email": "ops@example.test", "acme_storage_path": str(certs), "acme_domains": NAMES}}}}))
    as_json = subprocess.run([binary, "validate", "--config", str(json_config)], env=env, capture_output=True, text=True)
    assert as_json.returncode == 0, as_json.stderr

    ctx = ssl.create_default_context(cafile=str(root_pem))
    log = path / "gateway.log"
    bundle = certs / f"{NAMES[0]}.json"
    with gateway(binary, acl, env, log) as process:
        live = wait_until(lambda: peer(ctx, tls), process, log)
        with live:
            assert live.version() == "TLSv1.3"
            assert x509.load_der_x509_certificate(live.getpeercert(True)).serial_number == bootstrap.serial_number
            health(live)
            ca.release.set()
            wait_until(lambda: ca.issued and peer_serial(ctx, tls) == ca.issued.serial_number, process, log)
            health(live)
        assert ca.orders == 1 and ca.bad_nonce_tested and not ca.errors, ca.errors
        conn = http.client.HTTPConnection("127.0.0.1", ca.gateway_http, timeout=3)
        try:
            conn.request("GET", WELL_KNOWN + ca.tokens[0])
            with conn.getresponse() as response:
                assert response.status == 404 and b"Not found" in response.read(), response.status
        finally:
            conn.close()
        assert bundle.stat().st_mode & 0o777 == 0o600 and account.stat().st_mode & 0o777 == 0o600
        issued_serial = ca.issued.serial_number
        original_key = account.read_bytes()
        for domain in NAMES:
            stored = json.loads((certs / f"{domain}.json").read_bytes())
            assert stored["domain"] == domain
            assert (certs / f"{domain}.crt").read_text() == stored["cert_pem"]
            assert (certs / f"{domain}.key").read_text() == stored["key_pem"]

    if rust:
        compatible = subprocess.run([rust, "validate", "--config", str(acl)], capture_output=True, text=True)
        assert compatible.returncode == 0, compatible.stderr
        print("PASS: Rust validates the certificate and PKCS#8 account key written by K")

    log = path / "gateway-restart.log"
    with gateway(binary, acl, env, log) as process:
        assert wait_until(lambda: peer_serial(ctx, tls), process, log) == issued_serial
        time.sleep(0.4)
        assert ca.orders == 1

    # Rust stores include certificate validity in the authoritative JSON bundle.
    previous = json.loads(bundle.read_bytes())
    previous["expires_at"] = previous["issued_at"] + 86400
    bundle.write_text(json.dumps(previous))
    for file in certs.iterdir():
        file.chmod(0o644)
    ca.release.clear()
    log = path / "gateway-renew.log"
    with gateway(binary, acl, env, log) as process:
        assert wait_until(lambda: peer_serial(ctx, tls), process, log) == issued_serial
        ca.release.set()
        wait_until(lambda: ca.orders == 2 and ca.issued and peer_serial(ctx, tls) == ca.issued.serial_number, process, log)
        assert ca.issued.serial_number != issued_serial and account.read_bytes() == original_key and not ca.errors, ca.errors
        assert bundle.stat().st_mode & 0o777 == 0o600
        invalid_store = path / "file-as-storage"
        invalid_store.write_bytes(b"file")
        acl.write_text(config.replace(str(certs), str(invalid_store)))
        process.send_signal(signal.SIGHUP)
        wait_until(lambda: "configuration reload rejected: ACME storage path" in log.read_text(), process, log)
        assert peer_serial(ctx, tls) == ca.issued.serial_number
        acl.write_text(config.replace("acme = true", "acme = false"))
        process.send_signal(signal.SIGHUP)
        wait_until(lambda: peer_serial(ctx, tls) == bootstrap.serial_number, process, log)
    print("PASS: ACME HTTP-01, badNonce retry, hot TLS install, storage restart, renewal and validated reload")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("gateway", type=lambda name: str(Path(name).resolve()))
    parser.add_argument("--rust", type=lambda name: str(Path(name).resolve()))
    opts = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="kgw-acme-") as temp, http.server.ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as ca:
        ca.nonces, ca.errors, ca.jwk = set(), [], None
        ca.bad_nonce_tested, ca.orders = False, 0
        ca.issued = None
        ca.release = threading.Event()
        ca.key = ec.generate_private_key(ec.SECP256R1())
        dn = subject("Local ACME test CA")
        ca.root = sign(x509.CertificateBuilder().subject_name(dn).issuer_name(dn).public_key(ca.key.public_key())
                       .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
                       .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                           key_encipherment=False, data_encipherment=False, key_agreement=False,
                           key_cert_sign=True, crl_sign=True, encipher_only=False, decipher_only=False), True)
                       .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca.key.public_key()), False), ca.key)
        try:
            check(opts.gateway, Path(temp).resolve(), ca, opts.rust)
        finally:
            ca.release.set()
            # The fixture is also closed by the enclosing server context.
            if getattr(ca, "worker", None):
                ca.shutdown()
                ca.worker.join()


if __name__ == "__main__":
    main()
