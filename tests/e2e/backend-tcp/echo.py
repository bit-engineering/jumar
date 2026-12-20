"""Raw TCP echo backend for the #63 passthrough e2e tests.

Echoes everything it receives back to the sender. When the jumar client
prepends a PROXY line (route opt-in proxy_protocol), the visitor sees
that line echoed back first — which is exactly what run.sh asserts
(PROXY line format and the frame's edge port as destination port).
"""

import socket

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 3008))
s.listen(16)
while True:
    c, _ = s.accept()
    try:
        while True:
            data = c.recv(4096)
            if not data:
                break
            c.sendall(data)
    except Exception:
        pass
    finally:
        c.close()
