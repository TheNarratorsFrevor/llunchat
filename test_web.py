import socket
import threading
import unittest
from http.server import BaseHTTPRequestHandler
from unittest import mock

import web


class Hello(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass


class WebTest(unittest.TestCase):
    def test_slow_clients_are_limited_and_hung_up_on(self):
        with mock.patch.multiple(web, MAX_CONNECTIONS=2, MAX_SECONDS=1):
            server = web.Server(("127.0.0.1", 0), Hello)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)

            def connect():
                client = socket.create_connection(server.server_address, timeout=5)
                self.addCleanup(client.close)
                return client

            slow = [connect(), connect()]
            for client in slow:
                client.sendall(b"GET / HTTP/1.0\r\nX: ")
            self.assertEqual(connect().recv(100), b"")  # full: turned away at once
            for client in slow:
                self.assertEqual(client.recv(100), b"")  # out of time
            server.free.acquire(timeout=5)
            server.free.release()
            polite = connect()
            polite.sendall(b"GET / HTTP/1.0\r\n\r\n")
            self.assertIn(b"204", polite.recv(100))


if __name__ == "__main__":
    unittest.main()
