"""A small HTTP server that slow or rude clients cannot tie up."""

import logging
import socket
import threading
from http.server import ThreadingHTTPServer

log = logging.getLogger("llunchat.web")

MAX_CONNECTIONS = 64
MAX_SECONDS = 10  # for a whole connection, however slowly its bytes arrive


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, *args):
        super().__init__(*args)
        self.free = threading.BoundedSemaphore(MAX_CONNECTIONS)

    def process_request(self, request, client_address):
        if not self.free.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.free.release()
            raise

    def process_request_thread(self, request, client_address):
        def hang_up():
            try:
                request.shutdown(socket.SHUT_RDWR)
            except OSError:  # already closed
                pass

        timer = threading.Timer(MAX_SECONDS, hang_up)
        timer.daemon = True
        timer.start()
        try:
            super().process_request_thread(request, client_address)
        finally:
            timer.cancel()
            self.free.release()

    def handle_error(self, request, client_address):
        # The default prints the visitor's address.
        log.info("A connection was dropped")
