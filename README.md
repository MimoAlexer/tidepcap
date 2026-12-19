# Tidepcap

Read a saved Ethernet capture and rank its IP endpoints and bidirectional conversations by frame bytes. The native Rust binary uses only the standard library. It opens inputs read-only, never resolves names and has no capture or network interface.

## Run from this directory

Use a recent stable Rust toolchain with Cargo and a native linker. Tested on Linux x86-64 with Rust 1.100.1. From a Git checkout, first generate the synthetic captures with Python 3. Binary fixtures are excluded from Git.

    python3 fixtures/generate.py
    cargo build --release --locked --offline
    cargo test --locked --offline
    target/release/tidepcap fixtures/mixed.pcap
    target/release/tidepcap --proto tcp --json fixtures/big-nano.pcap
    target/release/tidepcap - --port 53 --vlan 42 --host 192.0.2.1 < fixtures/mixed.pcap
    target/release/tidepcap fixtures/short.pcap

The final command deliberately exits 2 with a record 5 error. A valid capture with no matches returns 0. Diagnostics go to stderr. No summary is emitted until the entire stream has passed validation, including records excluded by filters.

After building, verify JSON with an independent Python 3 parser

    python3 tests/check_json.py

The mixed and big-endian nanosecond samples contain identical frames. The short sample lacks the final byte. These are parser fixtures with placeholder checksums and payloads.

## Example

The combined host, port and VLAN query above begins with

    2 of 5 frames matched | 120 bytes

Its single flow is

    udp [42] 192.0.2.1:53000 <-> 198.51.100.9:53

See examples/summary.txt for the full unfiltered output and examples/tcp.json for formatted JSON.

## Interpretation

- Pass one input path or - for stdin. Use --help for syntax. Each filter may be supplied once or repeated with the last value taking precedence. Different filters combine with AND. --host is an exact IPv4 or IPv6 address. --port accepts 0 through 65535. Both match either side independently. --vlan matches any tag ID from 0 through 4094.
- --proto accepts ipv4, ipv6, tcp, udp, fragment, other-ip or non-ip. Protocol rows overlap across layers. VLAN counts a tagged frame once. Bytes include captured link headers and padding.
- Endpoints aggregate by IP across VLANs, counting each distinct address once per frame. Flows group TCP or UDP by ordered VLAN stack and a sorted pair of IP/port sockets. Reversed packets merge. Reuse of the same tuple merges across time. Empty brackets mean untagged.
- --top N (positive) limits each endpoint and flow table separately. Ties sort by displayed name. JSON records counts all input frames, matched and bytes describe the filtered subset, and each table_count field gives its full size before limiting.

## Scope and limits

Classic PCAP 2.4 with link field exactly 1, both byte orders and microsecond or nanosecond timestamps. No PCAPNG, other link types or extra link flags. Strictly rejects snapshot clipping, inconsistent lengths, frames over 1 MiB, over eight stacked tags or over sixteen supported IPv6 extensions. Handles IPv4 header options by length and skips IPv6 hop-by-hop, routing, destination options, AH and atomic fragment headers. Actual fragments count toward endpoints and fragment totals without port inference or reassembly. Unsupported protocols are counted without validating their payloads. No checksum validation, application decoding or IPv6 jumbograms. EOF exactly between records is indistinguishable from a complete file.

Reads one frame at a time. Memory also grows with unique endpoints and flows, including when --top is used. Output is assembled in memory. Use narrower filters on high-cardinality captures.
