import http.client
import io
import socket
import sys
import types
import unittest

import settings

settings.init()
settings.Config.PY2OR3 = "PY3"

_http = types.ModuleType("servers.HTTP")
_http.RespondWithFile = None
sys.modules.setdefault("servers.HTTP", _http)

from servers import HTTP_Proxy


class ErrorSocket:
    def __init__(self, error):
        self.error = error

    def connect(self, address):
        raise self.error


class ProxyHandler(HTTP_Proxy.HTTP_Proxy):
    def __init__(self):
        self.wfile = io.BytesIO()
        self.client_address = ("127.0.0.1", 12345)
        self.request_version = "HTTP/1.1"
        self.command = "GET"
        self.requestline = "GET http://example.com/ HTTP/1.1"
        self.headers = http.client.HTTPMessage()
        self.rfile = io.BytesIO()

    def log_message(self, format, *args):
        pass


class HTTPProxyConnectErrorTest(unittest.TestCase):
    def connect_error(self, error):
        handler = ProxyHandler()
        result = handler._connect_to("example.com:80", ErrorSocket(error))
        return result, handler.wfile.getvalue()

    def test_timeout_returns_gateway_timeout(self):
        result, response = self.connect_error(socket.timeout("timed out"))
        self.assertEqual(result, 0)
        self.assertTrue(response.startswith(b"HTTP/1.0 504 timed out\r\n"))
        self.assertIn(b"timed out", response)

    def test_connection_error_returns_bad_gateway(self):
        result, response = self.connect_error(OSError(111, "Connection refused"))
        self.assertEqual(result, 0)
        self.assertTrue(response.startswith(b"HTTP/1.0 502 Connection refused\r\n"))
        self.assertIn(b"Connection refused", response)


if __name__ == "__main__":
    unittest.main()
