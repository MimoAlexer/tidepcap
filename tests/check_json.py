"""Run from the project root after cargo build --release."""
import json
import subprocess
from pathlib import Path

def report(*args):
    return json.loads(subprocess.check_output(['target/release/tidepcap', '--json',
                                               'fixtures/mixed.pcap', *args]))

assert report('--proto', 'tcp') == json.loads(Path('examples/tcp.json').read_text())
r = report('--top', '1')
assert r['records'] == r['matched'] == 5 and r['bytes'] == 330
assert r['flows_count'] == 3 and len(r['flows']) == len(r['endpoints']) == 1
assert r['flows'][0]['frames'] == 2
assert report('--port', '0')['flows'] == []
print('JSON checks passed')

# Construct the two remaining IP/transport combinations independently
# using fixed wire bytes, including IPv4 and TCP options.
import struct

v4tcp = bytes.fromhex(
    '000000000001 000000000002 0800 '
    '4600 0030 1234 4000 4006 0000 c0000203 c0000204 01010000 '
    '0050 3039 00000001 00000000 6002 ffff 0000 0000 020405b4')
v6udp = bytes.fromhex(
    '000000000001 000000000002 88a8 0064 8100 0014 86dd '
    '60000000 0008 11 40 20010db8000000000000000000000001 '
    '20010db8000000000000000000000002 04d2 007b 0008 0000')
for endian in '<>':
    for magic in (0xa1b2c3d4, 0xa1b23c4d):
        raw = struct.pack(endian+'IHHIIII', magic, 2, 4, 0, 0, 65535, 1)
        for frame in (v4tcp, v6udp):
            raw += struct.pack(endian+'IIII', 0, 0, len(frame), len(frame)) + frame
        result = json.loads(subprocess.check_output(
            ['target/release/tidepcap', '-', '--json'], input=raw))
        assert result['matched'] == 2
        assert result['flows'] == [
            dict(name='udp [100, 20] [2001:db8::1]:1234 <-> [2001:db8::2]:123', frames=1, bytes=70),
            dict(name='tcp [] 192.0.2.3:80 <-> 192.0.2.4:12345', frames=1, bytes=62)]
print('All four PCAP header variants passed')
