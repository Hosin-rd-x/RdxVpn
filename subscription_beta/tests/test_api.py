from contextlib import closing, redirect_stderr
import http.client
import io
import json
from pathlib import Path
import tempfile
import threading
import unittest

from subscription_beta import api
from subscription_beta.store import Store


TOKEN = "a1" * 32
OTHER = "b2" * 32
NOW = 1700000000


class ApiTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.store = Store(Path(scratch.name) / "beta.sqlite3", clock=lambda: NOW)
        self.server = api.make_server(self.store, port=0)
        self.addCleanup(self.server.server_close)
        self.worker = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        self.worker.start()
        self.addCleanup(self.worker.join, 3)
        self.addCleanup(self.server.shutdown)

    def request(self, path, body=None, *, token=TOKEN, method="POST", headers=None):
        if body is None:
            body = {}
        if not isinstance(body, bytes):
            body = json.dumps(body).encode()
        request_headers = {"Content-Type": "application/json; charset=UTF-8"}
        if token is not None:
            request_headers["Authorization"] = f"Bearer {token}"
        request_headers.update(headers or {})
        with closing(http.client.HTTPConnection(*self.server.server_address, timeout=3)) as client:
            client.request(method, path, body, headers=request_headers)
            response = client.getresponse()
            self.assertEqual(response.getheader("Content-Type"), "application/json; charset=utf-8")
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            self.assertEqual(response.getheader("Connection"), "close")
            return response.status, json.loads(response.read())

    def test_default_socket_is_loopback_only(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        with self.assertRaises(ValueError):
            api.make_server(self.store, host="0.0.0.0", port=0)

    def test_status_and_trial_follow_install_binding(self):
        inactive = {"expires_at": 0, "server_time": NOW, "active": False}
        active = {"expires_at": NOW + 86400, "server_time": NOW, "active": True}
        self.assertEqual(self.request("/v1/status"), (200, inactive))
        self.assertEqual(self.request("/v1/trial", {"device_id": "123ABC"}), (200, active))
        self.assertEqual(self.request("/v1/status"), (200, active))
        self.assertEqual(self.request("/v1/trial", {"device_id": "000123abc"}), (200, active))
        self.assertEqual(self.request("/v1/trial", {"device_id": "000123abc"}, token=OTHER),
                         (409, {"error": "trial_already_bound"}))
        self.assertEqual(self.request("/v1/status", token=OTHER), (200, inactive))

    def test_redeem_consumes_a_code_once(self):
        code = self.store.issue(30, 123)
        error = (400, {"error": "invalid_code"})
        self.assertEqual(self.request("/v1/redeem", {"code": "ff" * 16}, token=OTHER), error)
        granted = (200, {"expires_at": NOW + 30 * 86400, "server_time": NOW, "active": True})
        self.assertEqual(self.request("/v1/redeem", {"code": code}), granted)
        self.assertEqual(self.request("/v1/redeem", {"code": code}), granted)
        self.assertEqual(self.request("/v1/redeem", {"code": code}, token=OTHER), error)
        self.assertEqual(self.request("/v1/status", token=OTHER)[1]["expires_at"], 0)

    def test_auth_and_schema_validation_dont_mutate_store(self):
        self.assertEqual(self.request("/v1/trial", {"device_id": "1"}, token=None)[0], 401)
        self.assertEqual(self.request("/v1/status", token="a" * 63)[0], 401)
        self.assertEqual(self.request("/v1/status", headers={"Authorization": f"Basic {TOKEN}"})[0], 401)
        for path, body in (
            ("/v1/status", []), ("/v1/status", {"device_id": "1"}),
            ("/v1/trial", {}), ("/v1/trial", {"device_id": 1}),
            ("/v1/trial", {"device_id": "invalid"}),
            ("/v1/trial", b'{"device_id":"1","device_id":"2"}'),
            ("/v1/redeem", {"code": True}), ("/v1/status", b"\xff"),
            ("/v1/status", b"[" * 1100 + b"]" * 1100),
        ):
            with self.subTest(path=path, body=body):
                self.assertEqual(self.request(path, body)[0], 400)
        self.assertEqual(self.store.stats()["accounts"], 0)

    def test_http_framing_is_bounded(self):
        self.assertEqual(self.request("/v1/status", b" " * 4097)[0], 413)
        self.assertEqual(self.request("/v1/status", headers={"Content-Encoding": "gzip"})[0], 415)
        self.assertEqual(self.request("/v1/status", headers={"Content-Type": "text/plain"})[0], 415)
        self.assertEqual(self.request("/v1/status", headers={"Transfer-Encoding": "chunked"})[0], 400)
        self.assertEqual(self.request("/v1/status", headers={"Content-Length": "-1"})[0], 400)

    def test_no_admin_routes_and_no_secret_logged(self):
        capture = io.StringIO()
        with redirect_stderr(capture):
            self.assertEqual(self.request(f"/v1/issue?leak={TOKEN}")[0], 404)
            self.assertEqual(self.request("/v1/stats")[0], 404)
            self.assertEqual(self.request("/v1/revoke")[0], 404)
            self.assertEqual(self.request("/v1/status", method="PUT")[0], 405)
        self.assertEqual(capture.getvalue(), "")
