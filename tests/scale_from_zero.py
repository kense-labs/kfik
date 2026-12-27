"""Reserve the probed backend until the parity test requests activation."""
import errno
import http.server
from pathlib import Path
import socket
import socketserver
import sys
import time


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        b = b'{"s2z":"up"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)
    def log_message(self, *a): pass

class Backend(socketserver.ThreadingMixIn, http.server.HTTPServer):
    # No other fixture may share this address before listen().
    allow_reuse_address = False
    daemon_threads = True


def serve(directory):
    with Backend(("127.0.0.1", 0), Handler, bind_and_activate=False) as server:
        server.server_bind()
        address = server.server_address
        with socket.socket() as competitor:
            competitor.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                competitor.bind(address)
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
            else:
                raise AssertionError("inactive backend port available to another listener")
        ready = directory / "s2z.ready"
        ready.write_text(str(address[1]))
        ready.rename(directory / "s2z.port")
        while not (directory / "s2z.start").exists():
            time.sleep(0.02)
        server.server_activate()
        server.serve_forever()


if __name__ == "__main__":
    serve(Path(sys.argv[1]))
