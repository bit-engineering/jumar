"""Raw TCP probe for the e2e suite (#63).

Reads the message from stdin, sends it to 127.0.0.1:<port>, half-closes
the write side, and prints everything received until EOF/timeout.

Usage: printf 'ping\n' | python3 tcp_probe.py 12525
"""

import socket
import sys

port = int(sys.argv[1])
message = sys.stdin.buffer.read()

s = socket.create_connection(("127.0.0.1", port), timeout=5)
s.sendall(message)
s.shutdown(socket.SHUT_WR)
s.settimeout(5)
buf = b""
try:
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        buf += chunk
except socket.timeout:
    pass
sys.stdout.write(buf.decode(errors="replace"))
