"""In-process HTTP and HTTPS servers for fetch and transport tests."""

from __future__ import annotations

import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_FIXTURES = Path(__file__).resolve().parent / "fixtures"
_CERT = _FIXTURES / "localhost.crt"
_KEY = _FIXTURES / "localhost.key"

Route = tuple[int, list[tuple[str, str]]]
Routes = dict[str, Route]


class LocalServer:
    """Threaded HTTP server bound to 127.0.0.1 on an ephemeral port."""

    def __init__(self, routes: Routes, tls: bool = False) -> None:
        self.routes = routes
        self.requests: list[tuple[str, list[tuple[str, str]]]] = []
        self.tls = tls
        handler = _handler_for(self)
        self._httpd = _QuietThreadingHTTPServer(("127.0.0.1", 0), handler)
        self._httpd.daemon_threads = True
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(certfile=str(_CERT), keyfile=str(_KEY))
            self._httpd.socket = context.wrap_socket(self._httpd.socket, server_side=True)
        self.port = int(self._httpd.server_address[1])
        scheme = "https" if tls else "http"
        self.url = f"{scheme}://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self._thread.start()

    def close(self) -> None:
        """Stop the server and wait for the serve thread to exit."""
        self._httpd.shutdown()
        self._thread.join(timeout=2)
        self._httpd.server_close()


def _handler_for(server: LocalServer) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            server.requests.append((self.path, list(self.headers.items())))
            path = self.path.split("?", 1)[0]
            route = server.routes.get(path)
            if route is None:
                self.send_response(404)
                self.end_headers()
                return
            status, headers = route
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()

        def send_response(self, code: int, message: str | None = None) -> None:
            self.send_response_only(code, message)
            self.send_header("Date", self.date_time_string())

        def log_message(self, format: str, *args: object) -> None:
            return

    return Handler


class _QuietThreadingHTTPServer(ThreadingHTTPServer):
    def handle_error(self, request: object, client_address: tuple[str, int]) -> None:
        return
