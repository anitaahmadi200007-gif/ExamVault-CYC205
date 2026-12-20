"""For Wireshark: record our own TLS icon request, with synthetic local TCP framing.

Optional developer tool. Install dpkt==1.9.8 to regenerate a trace. It accepts no
network target and never captures traffic from any network interface.
"""

import socket
import ssl
import time
from pathlib import Path

import dpkt

ROOT = Path(__file__).resolve().parents[1]
LOCAL = "127.0.0.1"
PORT = 8443


def exchange():
    ctx = ssl.create_default_context(
        cafile=str(ROOT / "var" / "practice" / "localhost.crt")
    )
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(incoming, outgoing, server_hostname=LOCAL)
    records = []
    with socket.create_connection((LOCAL, PORT), timeout=5) as sock:

        def write():
            while outgoing.pending:
                data = outgoing.read()
                records.append((time.time(), 0, data))
                sock.sendall(data)

        def read():
            write()
            data = sock.recv(16384)
            if not data:
                incoming.write_eof()
                return False
            records.append((time.time(), 1, data))
            incoming.write(data)
            return True

        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                if not read():
                    raise RuntimeError("Local handshake ended early")
        tls.write(
            b"GET /static/mark.svg HTTP/1.1\r\nHost: 127.0.0.1:8443\r\nConnection: close\r\n\r\n"
        )
        write()
        reply = bytearray()
        while True:
            try:
                part = tls.read()
                if not part:
                    break
                reply.extend(part)
            except ssl.SSLWantReadError:
                if not read():
                    break
        assert b"200 OK" in reply and b"<svg" in reply
        print(tls.version(), tls.cipher()[0], "verified local icon response")
    return records


def save(records):
    # Framing only, never transmitted. The application bytes are the actual TLS records.
    seq = [1000, 6000]
    port = [54001, PORT]
    ip = socket.inet_aton(LOCAL)
    tcp = dpkt.tcp
    ts = records[0][0]
    with Path("ExamVault-TLS.pcap").open("xb") as out:
        writer = dpkt.pcap.Writer(out, linktype=dpkt.pcap.DLT_RAW)

        def frame(when, side, data, flags):
            other = 1 - side
            seg = tcp.TCP(
                sport=port[side],
                dport=port[other],
                seq=seq[side],
                ack=seq[other] if flags & tcp.TH_ACK else 0,
                flags=flags,
                data=data,
                win=65535,
            )
            packet = dpkt.ip.IP(
                src=ip, dst=ip, p=dpkt.ip.IP_PROTO_TCP, ttl=64, data=seg
            )
            writer.writepkt(bytes(packet), ts=when)
            seq[side] += len(data) + int(bool(flags & (tcp.TH_SYN | tcp.TH_FIN)))

        frame(ts - 0.003, 0, b"", tcp.TH_SYN)
        frame(ts - 0.002, 1, b"", tcp.TH_SYN | tcp.TH_ACK)
        frame(ts - 0.001, 0, b"", tcp.TH_ACK)
        for when, side, data in records:
            frame(when, side, data, tcp.TH_ACK | tcp.TH_PUSH)
        frame(when + 0.001, 1, b"", tcp.TH_ACK | tcp.TH_FIN)
        frame(when + 0.002, 0, b"", tcp.TH_ACK | tcp.TH_FIN)
        frame(when + 0.003, 1, b"", tcp.TH_ACK)
        writer.close()


if __name__ == "__main__":
    save(exchange())
