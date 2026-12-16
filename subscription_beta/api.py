"""Loopback-only, plain HTTP service for the isolated subscription beta.

Run with: python3 -m subscription_beta.api --db /path/to/beta.sqlite3
Only POST /v1/trial, /v1/status and /v1/redeem are served. Admin operations
remain local Python calls. Do not expose this beta listener directly to users.
"""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import socket
import sqlite3
from threading import BoundedSemaphore, Timer
from typing import cast

from .store import Store, TrialConflict

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
MAX_BODY_BYTES = 4096
MAX_CONNECTIONS = 32
IDLE_TIMEOUT = 4
REQUEST_DEADLINE = 10
_ROUTES = {"/v1/trial": "device_id", "/v1/status": None, "/v1/redeem": "code"}
_BEARER = re.compile(r"Bearer +([0-9a-f]{64})", re.ASCII | re.IGNORECASE)
_CONTENT_LENGTH = re.compile(r"[0-9]{1,20}", re.ASCII)


def _strict_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate field")
    return result


class _RequestError(Exception):
    def __init__(self, status, error):
        self.status = status
        self.error = error


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        # Neither valid nor malformed requests may put credentials in logs.
        pass

    def _reply(self, status, payload):
        self.close_connection = True
        data = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response_only(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if status == 401:
            self.send_header("WWW-Authenticate", "Bearer")
        if status == 405:
            self.send_header("Allow", "POST")
        self.end_headers()
        if getattr(self, "command", None) != "HEAD":
            self.wfile.write(data)

    def send_error(self, code, message=None, explain=None):
        # BaseHTTPRequestHandler normally echoes parser errors and methods.
        if code == 501:
            path = getattr(self, "path", None)
            code = 405 if path in _ROUTES else 404
        error = {404: "not_found", 405: "method_not_allowed"}.get(code, "bad_request")
        self._reply(code, {"error": error})

    def _token(self):
        auth = self.headers.get_all("Authorization", [])
        match = _BEARER.fullmatch(auth[0]) if len(auth) == 1 else None
        if not match:
            raise _RequestError(401, "unauthorized")
        return match[1]

    def _body(self, field):
        if "Transfer-Encoding" in self.headers:
            raise _RequestError(400, "bad_request")
        lengths = self.headers.get_all("Content-Length", [])
        if not lengths:
            raise _RequestError(411, "length_required")
        if len(lengths) != 1 or not _CONTENT_LENGTH.fullmatch(lengths[0]):
            raise _RequestError(400, "bad_request")
        length = int(lengths[0])
        if length > MAX_BODY_BYTES:
            raise _RequestError(413, "body_too_large")
        content_types = self.headers.get_all("Content-Type", [])
        if (len(content_types) != 1 or self.headers.get_content_type() != "application/json"
                or self.headers.get_content_charset("utf-8") != "utf-8"
                or "Content-Encoding" in self.headers):
            raise _RequestError(415, "unsupported_media_type")
        data = self.rfile.read(length)
        if len(data) != length:
            raise _RequestError(400, "bad_request")
        body = json.loads(data.decode("utf-8"), object_pairs_hook=_strict_object)
        if not isinstance(body, dict) or body.keys() != ({field} if field else set()):
            raise _RequestError(400, "bad_request")
        if field is not None and not isinstance(body[field], str):
            raise _RequestError(400, "bad_request")
        return body

    def do_POST(self):
        try:
            if self.path not in _ROUTES:
                raise _RequestError(404, "not_found")
            token = self._token()
            body = self._body(_ROUTES[self.path])
            store = cast(_Server, self.server).store
            if self.path == "/v1/status":
                result = store.status(token)
            elif self.path == "/v1/trial":
                result = store.trial(token, body["device_id"])
            else:
                result = store.redeem(token, body["code"])
                if result is None:
                    raise _RequestError(400, "invalid_code")
            status = 200
        except _RequestError as exc:
            status, result = exc.status, {"error": exc.error}
        except TrialConflict:
            status, result = 409, {"error": "trial_already_bound"}
        except (ValueError, RecursionError):
            status, result = 400, {"error": "bad_request"}
        except TimeoutError:
            status, result = 408, {"error": "request_timeout"}
        except sqlite3.Error:
            status, result = 503, {"error": "store_unavailable"}
        self._reply(status, result)


class _Server(ThreadingHTTPServer):
    daemon_threads = False
    request_queue_size = MAX_CONNECTIONS

    def __init__(self, store, address):
        self.store = store
        self.slots = BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(address, _Handler)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        deadline = Timer(REQUEST_DEADLINE, self._disconnect, args=(request,))
        try:
            request.settimeout(IDLE_TIMEOUT)
            deadline.start()
            super().process_request_thread(request, client_address)
        finally:
            deadline.cancel()
            self.slots.release()

    @staticmethod
    def _disconnect(request):
        try:
            request.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def handle_error(self, request, client_address):
        # Server-side exceptions and closed sockets must not dump request data.
        pass


def make_server(store: Store, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT):
    if host != DEFAULT_HOST:
        raise ValueError("beta API must bind to 127.0.0.1")
    return _Server(store, (host, port))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, help="path to a private beta SQLite file")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args()
    with make_server(Store(args.db), port=args.port) as server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
