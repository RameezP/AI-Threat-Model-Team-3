"""Local server for the Team 3 TARA Console.

Adapted from the Team 2 reference frontend server. Run from team3/:

    .venv\\Scripts\\python frontend/server.py            # http://127.0.0.1:8090

Serves static files inside frontend/ and forwards /api/* to the FastAPI backend
(default http://127.0.0.1:8300), including streaming Server-Sent Events (/stream).
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

FRONT = Path(__file__).resolve().parent

STATIC_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".png": "image/png",
    ".woff2": "font/woff2",
}
NOT_SERVED = {"design", "tools", "tests"}
FORWARD_HEADERS = ("content-type", "accept", "last-event-id")
CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
MAX_BODY = 4 * 1024 * 1024
BACKEND_TIMEOUT = 600


class Config:
    port = 8090
    backend_host = "127.0.0.1"
    backend_port = 8300


class Handler(BaseHTTPRequestHandler):
    server_version = "Team3Frontend/1"
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send(self, status: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload: object) -> None:
        self._send(status, json.dumps(payload).encode("utf-8"), "application/json; charset=utf-8")

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        allowed = {f"127.0.0.1:{Config.port}", f"localhost:{Config.port}"}
        if host not in allowed:
            return False
        origin = self.headers.get("Origin")
        return not origin or origin.lower() in {f"http://{h}" for h in allowed}

    def _read_body(self) -> bytes | None:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            return None
        if length < 0 or length > MAX_BODY:
            return None
        return self.rfile.read(length) if length else b""

    def do_GET(self) -> None:  # noqa: N802
        self._route()

    def do_HEAD(self) -> None:  # noqa: N802
        self._route()

    def do_POST(self) -> None:  # noqa: N802
        self._route()

    def do_PUT(self) -> None:  # noqa: N802
        self._json(HTTPStatus.METHOD_NOT_ALLOWED, {"error": "method not allowed"})

    do_DELETE = do_PATCH = do_PUT  # noqa: N815

    def _route(self) -> None:
        if not self._host_ok():
            self._json(HTTPStatus.FORBIDDEN, {"error": "Host or Origin not allowed."})
            return
        parts = urlsplit(self.path)
        path = parts.path
        if path.startswith("/api/"):
            self._proxy(parts)
        elif self.command in ("GET", "HEAD"):
            self._static(path)
        else:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def _proxy(self, parts) -> None:  # noqa: ANN001
        body = self._read_body() if self.command == "POST" else None
        if body is None and self.command == "POST":
            self._json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body too large"})
            return
        headers = {k: v for k, v in self.headers.items() if k.lower() in FORWARD_HEADERS}
        target = parts.path + (f"?{parts.query}" if parts.query else "")
        try:
            conn = http.client.HTTPConnection(
                Config.backend_host, Config.backend_port, timeout=BACKEND_TIMEOUT
            )
            conn.request(self.command, target, body=body, headers=headers)
            resp = conn.getresponse()
            ctype = resp.getheader("Content-Type") or "application/octet-stream"
            if ctype.startswith("text/event-stream"):
                self.send_response(resp.status)
                self.send_header("Content-Type", ctype)
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.send_header("Content-Security-Policy", CSP)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                try:
                    while True:
                        line = resp.fp.readline()
                        if not line:
                            break
                        self.wfile.write(line)
                        self.wfile.flush()
                except (OSError, BrokenPipeError):
                    pass
                finally:
                    conn.close()
                return
            data = resp.read()
            extra = {}
            disp = resp.getheader("Content-Disposition")
            if disp:
                extra["Content-Disposition"] = disp
            self._send(resp.status, data, ctype, extra)
            conn.close()
        except (OSError, http.client.HTTPException):
            self._json(
                HTTPStatus.BAD_GATEWAY,
                {
                    "error": "backend_unreachable",
                    "detail": f"No answer from http://{Config.backend_host}:{Config.backend_port}. "
                    "Start the Team 3 API first (uvicorn api.server:app --port 8300).",
                },
            )

    def _static(self, path: str) -> None:
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        if "\\" in rel or rel.startswith(("/", ".")) or ".." in rel.split("/") or ":" in rel:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        candidate = (FRONT / rel).resolve()
        try:
            top = candidate.relative_to(FRONT).parts[0]
        except (ValueError, IndexError):
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        if top in NOT_SERVED:
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        ctype = STATIC_TYPES.get(candidate.suffix.lower())
        hidden = any(part.startswith(".") for part in candidate.relative_to(FRONT).parts)
        if ctype is None or hidden or not candidate.is_file():
            self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
            return
        self._send(200, candidate.read_bytes(), ctype)


def main() -> int:
    parser = argparse.ArgumentParser(description="Local server for the Team 3 TARA Console.")
    parser.add_argument("--port", type=int, default=8090)
    parser.add_argument("--backend", default=os.environ.get("TEAM3_BACKEND", "http://127.0.0.1:8300"))
    args = parser.parse_args()
    backend = urlsplit(args.backend)
    if backend.hostname not in ("127.0.0.1", "localhost", "::1") or not backend.port:
        print("The backend must be a loopback address with a port, e.g. http://127.0.0.1:8300")
        return 2
    Config.port = args.port
    Config.backend_host = "127.0.0.1" if backend.hostname == "localhost" else backend.hostname
    Config.backend_port = backend.port
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.daemon_threads = True
    print(f"Team 3 TARA Console: http://127.0.0.1:{args.port}")
    print(f"  backend          : http://{Config.backend_host}:{Config.backend_port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
