"""Echo backend for the e2e PROXY-protocol test.

Reports the X-Forwarded-For header it received. Caddy (in front of this
backend) terminates the PROXY line written by the jumar client and sets
X-Forwarded-For from it. The visitor's real IP must appear here, and a
spoofed X-Forwarded-For sent by the visitor must NOT win (Caddy ignores
incoming XFF by default).
"""
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        xff = self.headers.get("X-Forwarded-For", "")
        body = f"xff={xff}\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


HTTPServer(("0.0.0.0", 3004), Handler).serve_forever()
