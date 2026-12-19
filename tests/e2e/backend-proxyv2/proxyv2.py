"""e2e backend for the PROXY protocol v2 test (#52).

Parses the binary PROXY v2 header the jumar client prepends (route opt-in
proxy_protocol = "v2" / "v2-ssl"), then answers the piped HTTP request
with the parsed values: source IP, address family, and whether the
PP2_CLIENT_SSL TLV bit was set. The visitor's real IP (10.89.0.50, fixed
on the pinned proxynet) must appear here.
"""

import socket
import struct

SIG = b"\r\n\r\n\x00\r\nQUIT\n"


def recv_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def handle(conn):
    hdr = recv_exact(conn, 16)
    if hdr[:12] != SIG or hdr[12] != 0x21:
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        return
    fam = hdr[13]
    ln = struct.unpack(">H", hdr[14:16])[0]
    rest = recv_exact(conn, ln)
    if fam == 0x11:
        src = socket.inet_ntop(socket.AF_INET, rest[0:4])
        addr_len = 12
        family = 4
    elif fam == 0x21:
        src = socket.inet_ntop(socket.AF_INET6, rest[0:16])
        addr_len = 36
        family = 6
    else:
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
        return
    ssl = 0
    tlv = rest[addr_len:]
    i = 0
    while i + 3 <= len(tlv):
        t = tlv[i]
        l = struct.unpack(">H", tlv[i + 1 : i + 3])[0]
        if t == 0x20 and l >= 1 and (tlv[i + 3] & 0x01):
            ssl = 1  # PP2_TYPE_SSL with PP2_CLIENT_SSL
        i += 3 + l
    # Read the piped HTTP request headers.
    req = b""
    while b"\r\n\r\n" not in req:
        chunk = conn.recv(4096)
        if not chunk:
            break
        req += chunk
    body = f"src={src} fam={family} ssl={ssl}\n".encode()
    conn.sendall(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: "
        + str(len(body)).encode()
        + b"\r\nConnection: close\r\n\r\n"
        + body
    )
    conn.close()


s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", 3006))
s.listen(16)
while True:
    c, _ = s.accept()
    try:
        handle(c)
    except Exception:
        c.close()
