"""Rebuild deterministic parser samples. No sockets or third-party modules."""
from pathlib import Path
from struct import pack
from ipaddress import ip_address

def capture(frames, order='<', nano=False):
    magic = 0xa1b23c4d if nano else 0xa1b2c3d4
    data = pack(order+'IHHIIII', magic, 2, 4, 0, 0, 65535, 1)
    for i, frame in enumerate(frames):
        data += pack(order+'IIII', 1700000000+i, 123456789 if nano else 123456,
                     len(frame), len(frame)) + frame
    return data

def ethernet(kind, body, tags=()):
    header = bytes.fromhex('020000000001020000000002')
    for tag in tags:
        header += pack('!HH', 0x8100, tag)
    return (header + pack('!H', kind) + body).ljust(60, b'\0')

def udp(reverse=False, tags=(42,)):
    a, b = (ip_address(x).packed for x in ('192.0.2.1','198.51.100.9'))
    x, y = 53000, 53
    if reverse:
        a, b, x, y = b, a, y, x
    payload = pack('!HHHH', x, y, 12, 0) + b'test'
    header = pack('!BBHHHBBH', 0x45, 0, 32, 1, 0, 64, 17, 0)
    return ethernet(0x800, header + a + b + payload, tags)

def tcp():
    a, b = (ip_address(x).packed for x in ('2001:db8::1','2001:db8::2'))
    header = pack('!IHBB', 6 << 28, 28, 60, 64)
    extension = bytes([6]) + bytes(7)
    segment = pack('!HHIIHHHH', 44000, 443, 1, 0, 0x5002, 4096, 0, 0)
    return ethernet(0x86dd, header+a+b+extension+segment, (7,42))

if __name__ == '__main__':
    base = Path(__file__).parent
    frames = [udp(), udp(True), tcp(), udp(tags=()), ethernet(0x88b5, bytes(46))]
    (base/'mixed.pcap').write_bytes(capture(frames))
    (base/'big-nano.pcap').write_bytes(capture(frames, '>', True))
    (base/'short.pcap').write_bytes(capture(frames)[:-1])
