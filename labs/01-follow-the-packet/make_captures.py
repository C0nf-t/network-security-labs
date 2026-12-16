#!/usr/bin/env python3
"""Builds the six practice captures. Standard library only.

Every address and device is fictional. Run it again any time to reset the files:
    python3 make_captures.py
"""
import ipaddress
import struct
from pathlib import Path

OUT = Path(__file__).parent / "captures"
PC, GW, SRV_SIDE = "02:00:00:00:00:25", "02:00:00:00:00:01", "02:00:00:00:00:fe"
PRINTER, ROGUE, SERVER = "02:00:00:00:00:40", "02:00:00:00:00:99", "02:00:00:00:00:80"
PC_IP, GW_IP, PRN_IP, SRV_IP = "10.10.10.25", "10.10.10.1", "10.10.10.40", "10.20.20.80"
BCAST, ZERO = "ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"


def mac(m): return bytes.fromhex(m.replace(":", ""))
def ip4(a): return ipaddress.ip_address(a).packed


def checksum(data):
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def eth(dst, src, kind, body):
    return (mac(dst) + mac(src) + struct.pack("!H", kind) + body).ljust(60, b"\0")


def arp(op, smac, sip, tmac, tip, dst):
    return eth(dst, smac, 0x0806, struct.pack("!HHBBH", 1, 0x0800, 6, 4, op)
               + mac(smac) + ip4(sip) + mac(tmac) + ip4(tip))


class Capture:
    def __init__(self):
        self.t, self.frames, self.ident = 1_800_000_000.0, [], 100

    def add(self, frame, gap=0.001):
        self.t += gap
        self.frames.append((self.t, frame))

    def ip(self, dmac, smac, src, dst, proto, body, gap=0.001, ttl=64):
        self.ident += 1
        head = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), self.ident,
                           0x4000, ttl, proto, 0, ip4(src), ip4(dst))
        head = head[:10] + struct.pack("!H", checksum(head)) + head[12:]
        self.add(eth(dmac, smac, 0x0800, head + body), gap)

    def ping(self, dmac, smac, src, dst, kind, seq, gap=0.001, ttl=64):
        rest = struct.pack("!HH", 7, seq) + b"abcdefghijklmnopqrstuvwxyz012345"
        body = struct.pack("!BBH", kind, 0, checksum(struct.pack("!BBH", kind, 0, 0) + rest)) + rest
        self.ip(dmac, smac, src, dst, 1, body, gap, ttl)

    def tcp(self, dmac, smac, src, dst, sport, dport, seq, ack, flags, data=b"",
            gap=0.001, ttl=64, mss=None):
        opts = struct.pack("!BBH", 2, 4, mss) if mss else b""
        head = struct.pack("!HHIIBBHHH", sport, dport, seq, ack,
                           (5 + len(opts) // 4) << 4, flags, 64240, 0, 0) + opts
        pseudo = ip4(src) + ip4(dst) + struct.pack("!BBH", 0, 6, len(head) + len(data))
        head = head[:16] + struct.pack("!H", checksum(pseudo + head + data)) + head[18:]
        self.ip(dmac, smac, src, dst, 6, head + data, gap, ttl)

    def save(self, name):
        with open(OUT / name, "wb") as fh:
            fh.write(struct.pack("!IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for t, frame in self.frames:
                fh.write(struct.pack("!IIII", int(t), int(t % 1 * 1e6), len(frame), len(frame)) + frame)


SYN, SYNACK, ACK, PSH, FIN, RST = 0x02, 0x12, 0x10, 0x18, 0x11, 0x14


def resolve_gateway(c):
    c.add(arp(1, PC, PC_IP, ZERO, GW_IP, BCAST))
    c.add(arp(2, GW, GW_IP, PC, PC_IP, PC))


def healthy():
    c = Capture()
    c.add(arp(1, PC, PC_IP, ZERO, PRN_IP, BCAST))
    c.add(arp(2, PRINTER, PRN_IP, PC, PC_IP, PC))
    c.ping(PRINTER, PC, PC_IP, PRN_IP, 8, 1)
    c.ping(PC, PRINTER, PRN_IP, PC_IP, 0, 1)
    c.t += 2
    resolve_gateway(c)
    out = dict(dmac=GW, smac=PC, src=PC_IP, dst=SRV_IP, sport=50001, dport=80)
    back = dict(dmac=PC, smac=GW, src=SRV_IP, dst=PC_IP, sport=80, dport=50001, ttl=62)
    req = b"GET / HTTP/1.1\r\nHost: intranet.example.test\r\n\r\n"
    rsp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
    c.tcp(**out, seq=1000, ack=0, flags=SYN, mss=1460)
    c.tcp(**back, seq=5000, ack=1001, flags=SYNACK, mss=1460, gap=.012)
    c.tcp(**out, seq=1001, ack=5001, flags=ACK)
    c.tcp(**out, seq=1001, ack=5001, flags=PSH, data=req)
    a = 1001 + len(req)
    c.tcp(**back, seq=5001, ack=a, flags=PSH, data=rsp, gap=.015)
    s = 5001 + len(rsp)
    c.tcp(**out, seq=a, ack=s, flags=ACK)
    c.tcp(**out, seq=a, ack=s, flags=FIN, gap=.01)
    c.tcp(**back, seq=s, ack=a + 1, flags=FIN, gap=.012)
    c.tcp(**out, seq=a + 1, ack=s + 1, flags=ACK)
    c.save("01.pcap")


def case_two():
    c = Capture()
    for _ in range(5):
        c.add(arp(1, PC, PC_IP, ZERO, SRV_IP, BCAST), 1.0)
    c.save("02.pcap")


def case_three():
    c = Capture()
    resolve_gateway(c)
    for gap in (.001, 1, 2, 4, 8):
        c.tcp(GW, PC, PC_IP, SRV_IP, 50003, 443, 1000, 0, SYN, gap=gap, mss=1460)
    c.save("03.pcap")


def case_four():
    c = Capture()
    resolve_gateway(c)
    for n in range(3):
        c.tcp(GW, PC, PC_IP, SRV_IP, 50004 + n, 443, 1000, 0, SYN, gap=.5, mss=1460)
        c.tcp(PC, GW, SRV_IP, PC_IP, 443, 50004 + n, 0, 1001, RST, gap=.011, ttl=62)
    c.save("04.pcap")


def case_five():
    """Captured on the server side of the VPN tunnel."""
    c = Capture()
    c.ping(SERVER, SRV_SIDE, PC_IP, SRV_IP, 8, 1, ttl=62)
    c.ping(SRV_SIDE, SERVER, SRV_IP, PC_IP, 0, 1)
    inn = dict(dmac=SERVER, smac=SRV_SIDE, src=PC_IP, dst=SRV_IP, sport=50005, dport=443, ttl=62)
    out = dict(dmac=SRV_SIDE, smac=SERVER, src=SRV_IP, dst=PC_IP, sport=443, dport=50005)
    c.tcp(**inn, seq=1000, ack=0, flags=SYN, mss=1460, gap=1)
    c.tcp(**out, seq=5000, ack=1001, flags=SYNACK, mss=1460)
    c.tcp(**inn, seq=1001, ack=5001, flags=ACK, gap=.04)
    c.tcp(**inn, seq=1001, ack=5001, flags=PSH, data=b"\x2a" * 320)
    c.tcp(**out, seq=5001, ack=1321, flags=ACK)
    c.tcp(**out, seq=5001, ack=1321, flags=ACK, data=b"\x55" * 1460)
    for gap in (.3, .6, 1.2, 2.4, 4.8):
        c.tcp(**out, seq=5001, ack=1321, flags=ACK, data=b"\x55" * 1460, gap=gap)
    c.save("05.pcap")


def case_six():
    c = Capture()
    for _ in range(3):
        c.add(arp(1, PC, PC_IP, ZERO, GW_IP, BCAST), 2.0)
        c.add(arp(2, GW, GW_IP, PC, PC_IP, PC))
        c.add(arp(2, ROGUE, GW_IP, PC, PC_IP, PC), .004)
    c.save("06.pcap")


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for build in (healthy, case_two, case_three, case_four, case_five, case_six):
        build()
    print(f"Wrote 6 captures to {OUT}")
