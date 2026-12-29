"""Local Compose upstream. Echo TCP/UDP and serve a minimal chat completion."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import socketserver
import threading


class Chat(BaseHTTPRequestHandler):
    def do_GET(self):
        self.respond({"status": "ok", "backend": self.server.server_port})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.respond({"model": "qwen-2.5", "backend": self.server.server_port,
                      "choices": [{"message": {"role": "assistant", "content": "demo"}}],
                      "usage": {"prompt_tokens": 2, "completion_tokens": 1, "total_tokens": 3}})

    def respond(self, obj):
        data = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class TCP(socketserver.BaseRequestHandler):
    def handle(self):
        while data := self.request.recv(65536):
            self.request.sendall(data)


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        sock.sendto(data, self.client_address)


if __name__ == "__main__":
    for server in (ThreadingHTTPServer(("", 18082), Chat),
                   socketserver.ThreadingTCPServer(("", 19000), TCP),
                   socketserver.UDPServer(("", 19001), UDP)):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    ThreadingHTTPServer(("", 18081), Chat).serve_forever()
