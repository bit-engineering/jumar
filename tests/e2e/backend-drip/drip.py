"""e2e backend for the live-config-reload test (#6).

Answers one request by drip-feeding the body: response headers immediately,
then one body byte per second for ~11 seconds. A request to this backend is
therefore mid-flight across a config reload, which asserts that the server
soft-drain keeps the evicted connection alive for in-flight streams. The
1 s byte interval stays below the e2e idle timeout (2 s), so the drip
itself is not cut by #22.
"""

import socket
import time

BODY = b"hello drip\n"


def handle(conn):
    req = b""
    while b"\r\n\r\n" not in req:
        chunk = conn.recv(4096)
        if not chunk:
            return
        req += chunk
    head = (
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
        + str(len(BODY)).encode()
        + b"\r\nConnection: close\r\n\r\n"
    )
    conn.sendall(head)
    for byte in BODY:
        conn.sendall(bytes([byte]))
        time.sleep(1)
    conn.close()


s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 3007))
s.listen(8)
while True:
    c, _ = s.accept()
    try:
        handle(c)
    except Exception:
        c.close()
