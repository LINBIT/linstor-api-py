import io
import json
import os
import shutil
import socket
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from unittest import mock

from linstor.errors import LinstorApiCallError
from linstor.linstorapi import Linstor, MultiLinstor


class _Controller(ThreadingMixIn, HTTPServer):
    """A controller that only knows its version and an empty node list, which needs a valid token."""
    daemon_threads = True

    def __init__(self, valid_token):
        HTTPServer.__init__(self, ("127.0.0.1", 0), _ControllerHandler)
        self.valid_token = valid_token
        self.auth_headers = []  # Authorization header of every node list request
        self.on_unauthorized = None  # called before a HTTP 401 is answered
        self._connections = []
        threading.Thread(target=self.serve_forever, args=(0.01,), daemon=True).start()

    @property
    def uri(self):
        return "linstor://127.0.0.1:{p}".format(p=self.server_address[1])

    def handle_error(self, request, client_address):
        pass  # has_linstor_https() closes its connection without reading the answer

    def stop(self):
        self.shutdown()
        self.server_close()
        for connection in self._connections:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class _ControllerHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        BaseHTTPRequestHandler.setup(self)
        self.server._connections.append(self.request)

    def do_GET(self):
        if self.path == "/v1/controller/version":
            self._reply(200, {"version": "1.36.0", "build_time": "", "rest_api_version": "1.30.0"})
            return

        auth_header = self.headers.get("Authorization")
        self.server.auth_headers.append(auth_header)
        if auth_header == "Bearer " + self.server.valid_token:
            self._reply(200, [])
        else:
            if self.server.on_unauthorized:
                self.server.on_unauthorized()
            self._reply(401, [{"ret_code": -1, "message": "Unauthorized"}])

    def _reply(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


class TestAuthToken(unittest.TestCase):

    def setUp(self):
        tmp_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp_dir)
        self._auth_json = os.path.join(tmp_dir, "auth.json")
        self._mtime_ns = 0
        patcher = mock.patch.object(Linstor, "AUTH_JSON_PATH", self._auth_json)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _write_token(self, token):
        """Writes auth.json in place, like a satellite that does not replace the file."""
        with open(self._auth_json, "w") as auth_json_f:
            auth_json_f.write(json.dumps({"token": token}) + "\n")
        # do not depend on the timestamp granularity of the filesystem
        self._mtime_ns += 1000000000
        os.utime(self._auth_json, ns=(self._mtime_ns, self._mtime_ns))

    def _controller(self, valid_token):
        controller = _Controller(valid_token)
        self.addCleanup(controller.stop)
        return controller

    def _connect(self, lin):
        lin.allow_insecure = True
        lin.connect()
        self.addCleanup(lin.disconnect)
        return lin

    def test_token_reloaded_before_request(self):
        controller = self._controller("token1")
        self._write_token("token1")
        lin = self._connect(Linstor(controller.uri))
        with mock.patch.object(lin, "_read_auth_json", wraps=lin._read_auth_json) as read_auth_json:
            lin.node_list_raise()
            read_auth_json.assert_not_called()  # the file did not change

            controller.valid_token = "token2"
            self._write_token("token2")
            lin.node_list_raise()
            read_auth_json.assert_called_once_with()

        # the changed file is noticed before the request is sent, so no request was rejected
        self.assertEqual(["Bearer token1", "Bearer token2"], controller.auth_headers)

    def test_token_file_replaced(self):
        controller = self._controller("token1")
        self._write_token("token1")
        lin = self._connect(Linstor(controller.uri))
        lin.node_list_raise()

        # the satellite renames a new file over auth.json, here one that only differs in its inode
        controller.valid_token = "token2"
        os.rename(self._auth_json, self._auth_json + ".old")
        self._mtime_ns = 0
        self._write_token("token2")
        self.assertEqual(os.stat(self._auth_json + ".old").st_mtime_ns, os.stat(self._auth_json).st_mtime_ns)
        lin.node_list_raise()

        self.assertEqual(["Bearer token1", "Bearer token2"], controller.auth_headers)

    def test_token_file_created_later(self):
        controller = self._controller("token1")
        lin = self._connect(Linstor(controller.uri))
        self.assertRaises(LinstorApiCallError, lin.node_list_raise)

        self._write_token("token1")
        lin.node_list_raise()

        self.assertEqual([None, "Bearer token1"], controller.auth_headers)

    def test_retry_after_401(self):
        controller = self._controller("token1")
        self._write_token("token1")
        lin = self._connect(Linstor(controller.uri))
        lin.node_list_raise()

        # the token is replaced after the client looked at the file
        controller.valid_token = "token2"
        controller.on_unauthorized = lambda: self._write_token("token2")
        lin.node_list_raise()

        self.assertEqual(["Bearer token1", "Bearer token1", "Bearer token2"], controller.auth_headers)

    def test_401_with_unchanged_token(self):
        controller = self._controller("token2")
        self._write_token("token1")
        lin = self._connect(Linstor(controller.uri))

        with self.assertRaises(LinstorApiCallError) as raised:
            lin.node_list_raise()
        self.assertEqual("Unauthorized", raised.exception.main_error.message)

        # the request is not sent again with the same token
        self.assertEqual(["Bearer token1"], controller.auth_headers)

    def test_401_retried_only_once(self):
        controller = self._controller("token3")
        self._write_token("token1")
        lin = self._connect(Linstor(controller.uri))
        controller.on_unauthorized = lambda: self._write_token("token2")

        self.assertRaises(LinstorApiCallError, lin.node_list_raise)

        self.assertEqual(["Bearer token1", "Bearer token2"], controller.auth_headers)

    def test_token_of_caller_stays_fixed(self):
        controller = self._controller("token2")
        self._write_token("token2")
        lin = self._connect(Linstor(controller.uri, auth_token="token1"))

        self.assertRaises(LinstorApiCallError, lin.node_list_raise)
        self._write_token("token2")
        self.assertRaises(LinstorApiCallError, lin.node_list_raise)

        self.assertEqual(["Bearer token1", "Bearer token1"], controller.auth_headers)

    def test_unreadable_file_keeps_token(self):
        controller = self._controller("token1")
        self._write_token("token1")
        lin = self._connect(Linstor(controller.uri))

        # the satellite truncated the file, but did not write the token yet
        with open(self._auth_json, "w"):
            pass
        lin.node_list_raise()

        os.remove(self._auth_json)
        lin.node_list_raise()

        controller.valid_token = "token2"
        self._write_token("token2")
        lin.node_list_raise()

        self.assertEqual(["Bearer token1", "Bearer token1", "Bearer token2"], controller.auth_headers)

    def test_token_not_sent_over_http(self):
        controller = self._controller("token1")
        self._write_token("token1")
        lin = Linstor(controller.uri)
        with mock.patch("sys.stderr", new_callable=io.StringIO) as stderr:
            lin.connect()
        self.addCleanup(lin.disconnect)
        self.assertIn("not sending auth token over insecure connection", stderr.getvalue())

        self.assertRaises(LinstorApiCallError, lin.node_list_raise)
        self._write_token("token1")
        self.assertRaises(LinstorApiCallError, lin.node_list_raise)

        self.assertEqual([None, None], controller.auth_headers)

    def test_basic_auth_is_not_retried(self):
        controller = self._controller("token1")
        self._write_token("token1")
        lin = Linstor(controller.uri)
        lin.username = "admin"
        lin.password = "secret"
        self._connect(lin)

        self.assertRaises(LinstorApiCallError, lin.node_list_raise)

        self.assertEqual(["Basic YWRtaW46c2VjcmV0"], controller.auth_headers)

    def test_controller_failover(self):
        """The active controller changes and with it the token, as the satellite connects to the new one."""
        controller1 = self._controller("token1")
        controller2 = self._controller("token2")
        self._write_token("token1")
        lin = self._connect(MultiLinstor([controller1.uri, controller2.uri], keep_alive=True))
        lin.node_list_raise()

        controller1.stop()
        controller2.on_unauthorized = lambda: self._write_token("token2")
        lin.node_list_raise()

        self.assertEqual(["Bearer token1"], controller1.auth_headers)
        self.assertEqual(["Bearer token1", "Bearer token2"], controller2.auth_headers)


if __name__ == '__main__':
    unittest.main()
