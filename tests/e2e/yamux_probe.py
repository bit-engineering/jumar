#!/usr/bin/env python3
"""Raw yamux + wire-v4 control-channel probe (e2e, issues #104/#106).

Speaks just enough yamux (0.14 wire format) and wire-v4 framing to drive
adversarial scenarios against a real server:

  snapshot <n> <empty|valid>  send a RouteSnapshot with n routes; report
                              the ack (payload length) + whether the
                              connection stays open, or CLOSED
  flood <seconds>             flood Pings while never granting the server
                              send credit; report whether the server closes
                              the connection (write-stall guard, #106)

Yamux 0.14 wire notes (verified against the vendored crate):
- 12-byte header: version(u8)=0, type(u8), flags(u16 BE), stream_id(u32 BE),
  length(u32 BE). DATA=0, WINDOW_UPDATE=1, PING=2, GO_AWAY=3.
- WINDOW_UPDATE and PING carry their value (credit / ping id) in the header
  LENGTH field with an EMPTY body; only DATA frames carry a body, and only
  DATA frames consume body bytes on the wire.
- On an inbound SYN the peer's send window = our grant + 256 KiB default;
  no explicit ACK frame is sent — the stream is usable immediately.
- Flags: SYN=1, ACK=2, FIN=4, RST=8.

Usage: yamux_probe.py <mode> <host> <port> <servername> <token> <ca> [mode-args]
  snapshot ... <n> <empty|valid>
  flood    ... <seconds>
"""
import socket
import ssl
import struct
import sys
import time

Y_DATA, Y_WINDOW, Y_PING, Y_GOAWAY = 0, 1, 2, 3
F_SYN, F_ACK = 1, 2
CREDIT = 256 * 1024

T_HELLO, T_HELLO_ACK = 0x01, 0x02
T_PING, T_PONG = 0x10, 0x11
T_SNAPSHOT, T_SNAP_ACK = 0x20, 0x21


def varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        out.append(b | 0x80 if n else b)
        if not n:
            return bytes(out)


def ld(field, payload):
    """Length-delimited protobuf field."""
    return varint((field << 3) | 2) + varint(len(payload)) + payload


def identity(host, port):
    # Identity { listen_match = 1 (string), listen_port = 2 (uint32) }
    return ld(1, host.encode()) + varint(2 << 3) + varint(port)


class Probe:
    def __init__(self, host, port, servername, token, ca, client_id):
        ctx = ssl.create_default_context(cafile=ca)
        # The e2e test CA has no keyUsage extension; OpenSSL 3.x strict
        # mode (Python 3.13+ default verify flags) rejects it, while
        # curl/openssl s_client accept it. Drop only the strict flag —
        # chain + hostname verification stay on.
        if hasattr(ssl, 'VERIFY_X509_STRICT'):
            ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
        self.sock = ctx.wrap_socket(
            socket.create_connection((host, port), timeout=10),
            server_hostname=servername)
        self.sock.settimeout(10)
        req = (f'GET / HTTP/1.1\r\nHost: {servername}\r\n'
               f'Authorization: Bearer {token}\r\nConnection: Upgrade\r\n'
               f'Upgrade: jumar-control-v4\r\n\r\n')
        self.sock.sendall(req.encode())
        resp = b''
        while b'\r\n\r\n' not in resp:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError(f'closed during handshake: {resp!r}')
            resp += chunk
        status, _, rest = resp.partition(b'\r\n')
        if b' 101 ' not in status:
            raise RuntimeError(f'handshake rejected: {status!r}')
        self.buf = rest.partition(b'\r\n\r\n')[2]
        self.seq = 0
        self.send_credit = 0
        self.outbox = []  # queued control Pongs (payloads)
        self.client_id = client_id

    # ---- yamux layer ----
    def _yframe(self, ftype, flags, sid, length=0, body=b''):
        return struct.pack('>BBHII', 0, ftype, flags, sid, length) + body

    def _fill(self, timeout):
        self.sock.settimeout(max(0.01, timeout))
        try:
            chunk = self.sock.recv(65536)
        except socket.timeout:
            return False
        if not chunk:
            raise EOFError('connection closed by peer')
        self.buf += chunk
        return True

    def _frames(self):
        """Parse complete yamux frames; only DATA frames carry a body."""
        out = []
        while len(self.buf) >= 12:
            _ver, ftype, flags, sid, length = struct.unpack('>BBHII', self.buf[:12])
            if ftype == Y_DATA:
                if len(self.buf) < 12 + length:
                    break
                body = self.buf[12:12 + length]
                self.buf = self.buf[12 + length:]
            else:
                body = b''
                self.buf = self.buf[12:]
            out.append((ftype, flags, sid, length, body))
        return out

    def _control(self, body):
        """Parse one control frame from a yamux DATA payload."""
        if len(body) < 10:
            return None
        ver, mtype, seq, length = struct.unpack('<BBII', body[:10])
        if ver != 4 or len(body) < 10 + length:
            return None
        return mtype, seq, body[10:10 + length]

    def _send_frame(self, mtype, payload):
        """Raw control-frame send; caller must have credit. No reading."""
        self.seq += 1
        body = struct.pack('<BBII', 4, mtype, self.seq, len(payload)) + payload
        self.send_credit -= len(body)
        self.sock.sendall(self._yframe(Y_DATA, 0, 1, len(body), body))

    def _flush_outbox(self):
        """Send queued Pongs while credit allows. Never reads → no recursion."""
        while self.outbox:
            payload = self.outbox[0]
            need = 10 + len(payload) + 12
            if self.send_credit < need:
                return
            self.outbox.pop(0)
            self._send_frame(T_PONG, payload)

    def _handle(self, ftype, flags, sid, length, body, msgs):
        if ftype == Y_WINDOW and sid == 1:
            self.send_credit += length  # credit travels in the header length
        elif ftype == Y_DATA and sid == 1:
            m = self._control(body)
            if m:
                mtype, _seq, mpayload = m
                if mtype == T_PING:
                    self.outbox.append(mpayload)  # answered by _flush_outbox
                else:
                    msgs.append(m)
        elif ftype == Y_PING:
            # session ping: echo the id (header length field) with ACK
            self.sock.sendall(self._yframe(Y_PING, F_ACK, sid, length))
        elif ftype == Y_GOAWAY:
            raise EOFError('goaway')

    def pump(self, duration):
        """Read frames for up to `duration` s; queue pong answers; return
        other control messages as (mtype, seq, payload)."""
        end = time.time() + duration
        msgs = []
        while True:
            for ftype, flags, sid, length, body in self._frames():
                self._handle(ftype, flags, sid, length, body, msgs)
            self._flush_outbox()
            remaining = end - time.time()
            if remaining <= 0:
                return msgs
            if not self._fill(min(remaining, 0.25)):
                continue  # idle read timeout — keep waiting until the deadline

    def pump_until(self, pred, timeout):
        """Pump in small increments until pred(msgs) or the timeout."""
        end = time.time() + timeout
        msgs = []
        while time.time() < end:
            msgs.extend(self.pump(0.25))
            if pred(msgs):
                return msgs
        return msgs

    def send_control(self, mtype, payload):
        body_len = 10 + len(payload) + 12
        deadline = time.time() + 30
        while self.send_credit < body_len:
            if time.time() > deadline:
                raise RuntimeError('send credit never replenished')
            self.pump(0.25)  # collect window updates to replenish credit
        self._send_frame(mtype, payload)
        self._flush_outbox()

    def open_stream(self, grant=CREDIT):
        # Client opens stream 1 (SYN); the credit grant is the header
        # length field, body empty. No ACK frame is sent by the peer —
        # the stream is usable immediately. The peer's send window on the
        # new stream = our grant + its 256 KiB default; our initial send
        # credit is its default receive window (256 KiB).
        self.sock.sendall(self._yframe(Y_WINDOW, F_SYN, 1, grant))
        self.send_credit = CREDIT
        self.pump(0.3)  # collect anything immediate (e.g. session frames)

    def hello(self, grant=CREDIT):
        self.open_stream(grant)
        self.send_control(T_HELLO, ld(2, self.client_id.encode()))
        msgs = self.pump_until(lambda ms: any(m[0] == T_HELLO_ACK for m in ms), 10)
        if not any(m[0] == T_HELLO_ACK for m in msgs):
            raise RuntimeError('no HelloAck')


def mode_snapshot(probe, n, kind):
    probe.hello()
    routes = []
    for i in range(n):
        if kind == 'empty':
            routes.append(ld(1, b''))  # empty Route → rejected
        else:
            routes.append(ld(1, ld(1, identity(f'r{i}.apps.jumar.test', 8443))))
    probe.send_control(T_SNAPSHOT, b''.join(routes))
    try:
        msgs = probe.pump_until(lambda ms: any(m[0] == T_SNAP_ACK for m in ms), 10)
    except EOFError:
        print('CLOSED')
        return
    for mtype, _seq, pl in msgs:
        if mtype == T_SNAP_ACK:
            # still open? ping → expect pong
            probe.send_control(T_PING, varint(1 << 3) + varint(1))
            pong = probe.pump_until(lambda ms: any(m[0] == T_PONG for m in ms), 5)
            state = 'OPEN' if any(m[0] == T_PONG for m in pong) else 'NO-PONG'
            print(f'ACK payload_len={len(pl)} {state}')
            return
    print('NO-ACK ' + repr([(m[0], m[1]) for m in msgs]))


def mode_flood(probe, seconds):
    # Grant 0 credit: the server's send window on the stream is then just
    # its 256 KiB default — ~11k Pongs exhaust it and block its writer.
    probe.hello(grant=0)
    probe.send_control(T_SNAPSHOT, b'')
    msgs = probe.pump_until(lambda ms: any(m[0] == T_SNAP_ACK for m in ms), 10)
    if not any(m[0] == T_SNAP_ACK for m in msgs):
        print('NO-ACK-BEFORE-FLOOD')
        return
    probe.sock.settimeout(30)
    start = time.time()
    sent = 0
    ping = varint(1 << 3) + varint(1)
    try:
        while time.time() - start < seconds:
            # Burst-send without sleeping until our credit runs low...
            while probe.send_credit >= 64 and time.time() - start < seconds:
                try:
                    probe.send_control(T_PING, ping)
                    sent += 1
                except socket.timeout:
                    break
            # ...then read: collect window updates (replenishing OUR
            # credit) and answer the server's liveness pings — but never
            # send WINDOW_UPDATE, so the server's send credit drains.
            probe.pump(0.1)
    except (EOFError, BrokenPipeError, ssl.SSLError) as e:
        print(f'CLOSED during flood after ~{time.time() - start:.1f}s ({type(e).__name__})')
        return
    except socket.timeout:
        pass
    print(f'flood sent {sent} pings; waiting for close...')
    try:
        probe.pump(45)
        print('STILL-OPEN after wait (no close)')
    except EOFError:
        print(f'CLOSED after ~{time.time() - start:.1f}s total')


def main():
    mode = sys.argv[1]
    host, port, servername, token, ca = sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5], sys.argv[6]
    client_id = {'snapshot': 'snap-probe', 'flood': 'flood-probe'}[mode]
    probe = Probe(host, port, servername, token, ca, client_id)
    if mode == 'snapshot':
        mode_snapshot(probe, int(sys.argv[7]), sys.argv[8])
    elif mode == 'flood':
        mode_flood(probe, int(sys.argv[7]))
    else:
        raise SystemExit(f'unknown mode {mode}')


if __name__ == '__main__':
    main()
