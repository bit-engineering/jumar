"""Slow backend for the e2e stream-limit test: holds every request for 5
seconds so concurrent streams overlap and the derived per-source stream
budget (max(4, V/8) on server-limits/server-ratelimit) can be observed.
ThreadingHTTPServer so the held requests actually run concurrently.
"""
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        time.sleep(5)
        body = b"slow ok\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


ThreadingHTTPServer(("0.0.0.0", 3005), Handler).serve_forever()
