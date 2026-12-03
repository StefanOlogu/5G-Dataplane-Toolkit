# dataplane

A small 5G **User Plane Function (UPF)** written in Rust with Tokio, plus the packet parsers built along the way.

It decapsulates GTP-U traffic coming from a gNB, forwards the inner packets towards the data network,
encapsulates downlink traffic back into GTP-U with a 5G PDU Session Container, and answers GTP-U Echo
Requests. Every protocol parser is written by hand on top of raw byte slices: no packet-parsing crates.

## What a UPF does

In a 5G core, the UPF is the router between the radio network and the internet. The gNB (base station)
sends user traffic wrapped in GTP-U over the **N3** interface. The UPF unwraps it and sends it out on
**N6** (towards the data network), and it does the reverse for traffic going back to the phone.

```
              N3 (GTP-U over UDP :2152)                     N6
  ┌─────┐   ───────────────────────────────▶   ┌─────┐   ──────────▶   ┌──────────────┐
  │ gNB │      uplink: strip GTP-U header      │ UPF │                 │ data network │
  └─────┘   ◀───────────────────────────────   └─────┘   ◀──────────   └──────────────┘
              downlink: add GTP-U header +
              PDU Session Container (QFI)
```

Sessions are looked up by **uplink TEID** on N3 and by **UE IP address** on N6.

## Features

**UPF (`src/upf`)**
- Uplink: parses the GTP-U header, walks the extension header chain and forwards the T-PDU to the session's N6 peer.
- Downlink: matches the destination IPv4 address to a session and prepends a 16-byte GTP-U header with a
  PDU Session Container carrying the session's QFI. The header is written into reserved headroom in the
  receive buffer, so the packet is never copied.
- Answers GTP-U Echo Requests with an Echo Response (including the Recovery IE).
- Uplink and downlink run as separate Tokio tasks sharing the sockets through `Arc`. If either direction
  fails, the whole UPF stops instead of running half-broken.
- Lock-free counters (`AtomicU64`) for every forward and drop reason, printed every 10 seconds when they change.
- The forwarding decisions (`handle_uplink` / `handle_downlink`) are pure functions that return an action
  (`Forward`, `Reply`, `Drop(reason)`), kept separate from the socket I/O so they can be unit tested.

**GTP-U (`src/gtp`)**: header parsing (sequence number, N-PDU number, extension headers), G-PDU dispatch,
header builders and Echo Response construction.

**Other parsers**
- `src/pcap`, `src/net`: a pcap file reader that decodes Ethernet, IPv4/IPv6 and TCP/UDP headers.
- `src/dns`: DNS query builder and response parser, with name compression and protection against
  pointer loops.

## Project layout

```
src/
  upf/      UPF: session table, forwarding decisions, counters, async server
  gtp/      GTP-U parsing and building
  net/      Ethernet, IP and transport headers
  pcap/     pcap file format and the printing pipeline
  dns/      DNS messages
  wire.rs   shared big-endian readers and error type
  main.rs   pcap parser binary
  bin/      upf, dnsclient, echo and proxy binaries
tests/      integration test for the pcap parsing chain
data/       sample capture file
```

## Running

Requires Rust 1.85+ (edition 2024).

### UPF

```bash
cargo run --bin upf
```

This binds N3 on `0.0.0.0:2152` and N6 on a random port, with one static session:

| Field        | Value            |
|--------------|------------------|
| UE IP        | `10.45.0.2`      |
| Uplink TEID  | `1`              |
| Downlink TEID| `1`              |
| gNB          | `127.0.0.1:2153` |
| N6 peer      | `127.0.0.1:9000` |
| QFI          | `9`              |

In this lab setup N6 is a UDP socket: the decapsulated IP packet is sent as the UDP payload to the N6 peer,
and anything the N6 peer sends back is treated as a downlink IPv4 packet.

To try it, start the UPF and run this Python script in another terminal. It plays both the gNB and the N6 peer:

```python
import socket, struct

n6 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); n6.bind(("127.0.0.1", 9000))
gnb = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); gnb.bind(("127.0.0.1", 2153))

payload = b"hello from the UE"
gnb.sendto(struct.pack("!BBHI", 0x30, 0xFF, len(payload), 1) + payload, ("127.0.0.1", 2152))
data, upf_n6 = n6.recvfrom(2048)
print("N6 received:", data)

ipv4 = bytes([0x45] + [0] * 15 + [10, 45, 0, 2]) + b"reply"
n6.sendto(ipv4, upf_n6)
print("gNB received:", gnb.recvfrom(2048)[0].hex())
```

The downlink packet the gNB receives starts with `34ff…00000085 01000900`: a GTP-U header with the
extension flag set, followed by the PDU Session Container (type `0x85`, downlink, QFI 9).

### pcap parser

```bash
cargo run --bin dataplane
```

Reads `data/pcap_file.pcap` and prints every layer of every packet. Start of the output:

```
--- PCAP Global Header ---
Magic Number:  0xA1B2C3D4
Version:       2.4
Timezone:      0
SigFigs:       0
SnapLen:       262144 bytes
LinkType:      1 (Network type)

Starting to parse packets:

---PACKET NUMBER 1---

  Timestamp: 1788272531 seconds, 731018 microseconds  |  Included size: 1294  |  Original size: 1294

  Destination MAC address: F4:1D:6B:60:DB:01
  Source MAC address : 40:C2:BA:41:4D:53
  EtherType: 0x86DD
    Version:         6
    Traffic Class:   0x02
    Flow Label:      0x416D0
    Payload Length:  1240
    Next Header:     17
    Hop Limit:       64
    Source IP:       2a02:2f01:6801:1800:3b50:fb0a:bcfa:7321
    Destination IP:  2a00:1450:400d:80b::200e

  UDP Header:
    Src Port: 45931
    Dest Port: 443
    Length: 1240
    Checksum: 60123
```

### Other binaries

- `dnsclient`: resolves `example.com` through `1.1.1.1` using the DNS module.
- `echo` and `proxy`: a TCP echo server on `127.0.0.1:5050` and a proxy on `127.0.0.1:6060` that forwards
  to it. These were Tokio warm-up exercises.

## Tests

```bash
cargo test
```

63 tests. The parsers are tested against hand-written byte arrays, including truncated and malformed input.
The UPF tests start a real instance on loopback UDP sockets and check forwarding, echo replies, survival
after garbage packets, and the exact counter values.

## Limitations

This is a learning project, not a production UPF:

- No PFCP (N4): sessions are configured in code instead of coming from an SMF.
- Downlink handles IPv4 only.
- No QoS enforcement, usage reporting or buffering. The QFI is only marked on the packet.
- N6 is UDP rather than a TUN interface or raw IP.
