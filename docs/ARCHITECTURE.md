# AetherGuard-DPI — Architecture Deep Dive

> This document provides an in-depth technical walkthrough of the AetherGuard-DPI engine's internal architecture, data pipelines, and design decisions.

---

## Table of Contents

1. [Design Philosophy](#design-philosophy)
2. [Binary PCAP Processing Pipeline](#binary-pcap-processing-pipeline)
3. [Packet Dissection — Byte-Level Walkthrough](#packet-dissection--byte-level-walkthrough)
4. [DPI Engine State Machine](#dpi-engine-state-machine)
5. [Memory Model & Performance Characteristics](#memory-model--performance-characteristics)
6. [Web Server Architecture](#web-server-architecture)
7. [Security Considerations](#security-considerations)

---

## Design Philosophy

AetherGuard was designed around three core principles:

### 1. Zero Dependencies
The entire system — from binary parsing to web serving — uses only Python's standard library. This means:
- **No `scapy`**, no `dpkt`, no `pyshark` — all protocol parsing is hand-written with `struct`
- **No `Flask`**, no `FastAPI` — the HTTP server uses `http.server.BaseHTTPRequestHandler`
- **No `React`**, no `Tailwind` — the dashboard is pure HTML/CSS/JS

**Why?** This demonstrates deep understanding of underlying protocols rather than relying on abstraction libraries. It also means the project runs on any system with Python 3.8+ without any `pip install`.

### 2. Single-File Engine
All backend logic lives in `aetherguard.py`. While this is unconventional for production systems, it serves an important purpose:
- Easy to review — a single scroll through one file shows the complete system
- Easy to deploy — `python3 aetherguard.py` is all you need
- Easy to understand — no hunting through 20 files to trace a call chain

### 3. Correctness Over Speed
The engine uses single-threaded, synchronous processing. This was a deliberate choice:
- PCAP files are sequential by nature — packets must be processed in order
- Single-threaded code is easier to reason about and debug
- The bottleneck is typically disk I/O, not CPU, for PCAP processing
- Performance is still excellent: ~10,000+ packets/second on modern hardware

---

## Binary PCAP Processing Pipeline

### PCAP File Format (Libpcap)

The `.pcap` format (created by libpcap/tcpdump) is the industry standard for network captures. It's a simple binary format:

```
┌─────────────────────────────────────────────────────────────┐
│              PCAP GLOBAL HEADER (24 bytes)                   │
├────────────┬────────────┬────────────┬────────────────────────┤
│ Magic (4B) │ Ver (4B)   │ TZ+Acc(8B) │ SnapLen+LinkType(8B)  │
│ 0xa1b2c3d4 │ 2.4        │            │ 65535 + Ethernet(1)    │
└────────────┴────────────┴────────────┴────────────────────────┘
│              PACKET RECORD 1                                 │
├────────────┬────────────┬────────────┬────────────────────────┤
│ Timestamp  │ Timestamp  │ Captured   │ Original               │
│ Seconds(4B)│ Micros(4B) │ Length(4B) │ Length (4B)             │
├────────────┴────────────┴────────────┴────────────────────────┤
│              PACKET DATA (N bytes)                            │
│              [Ethernet Frame → IP → TCP/UDP → Payload]        │
└──────────────────────────────────────────────────────────────┘
│              PACKET RECORD 2 ...                             │
└──────────────────────────────────────────────────────────────┘
```

### AetherGuard's PCAP Reader

```mermaid
flowchart TD
    OPEN["Open file / BytesIO"] --> MAGIC{"Read Magic<br/>Number (4 bytes)"}
    MAGIC -->|"0xa1b2c3d4"| LE["Little Endian Mode"]
    MAGIC -->|"0xd4c3b2a1"| BE["Big Endian Mode"]
    MAGIC -->|"Other"| ERR["❌ Invalid PCAP"]
    
    LE --> HEADER["Parse Global Header<br/>Version, SnapLen, LinkType"]
    BE --> HEADER
    
    HEADER --> LOOP["Read Next Packet Header<br/>(16 bytes)"]
    
    LOOP --> CHECK{"Header bytes<br/>available?"}
    CHECK -->|"No"| DONE["✅ EOF — Return all packets"]
    CHECK -->|"Yes"| PARSE["Unpack: ts_sec, ts_usec,<br/>incl_len, orig_len"]
    
    PARSE --> DATA["Read packet data<br/>(incl_len bytes)"]
    DATA --> STORE["Append (header, data)<br/>to packet list"]
    STORE --> LOOP
    
    style ERR fill:#4a0000,stroke:#ff1744,color:#fff
    style DONE fill:#003300,stroke:#00e676,color:#fff
```

**Key Implementation Details:**
- **Endianness Detection**: The magic number `0xa1b2c3d4` tells us the file's byte order. Many tools write big-endian captures, so AetherGuard handles both.
- **Truncation Safety**: If `incl_len` claims more bytes than actually remain, the reader silently stops to avoid crashes.
- **Memory Efficiency**: All raw packet bytes are kept in memory as `bytes` objects — no unnecessary copying or object wrapping.

---

## Packet Dissection — Byte-Level Walkthrough

### Ethernet Header (14 Bytes)

```
Offset  Size  Field
─────────────────────────────
0       6     Destination MAC
6       6     Source MAC
12      2     EtherType
              0x0800 = IPv4
              0x0806 = ARP
              0x86DD = IPv6
```

**AetherGuard code path:**
```python
eth_type = struct.unpack("!H", data[12:14])[0]
if eth_type != 0x0800:  # Only process IPv4
    continue
```

### IPv4 Header (20-60 Bytes)

```
Offset  Size  Field
─────────────────────────────
14      1     Version(4b) + IHL(4b)
              IHL = (byte & 0x0F) * 4 → header length
15      1     DSCP + ECN
16      2     Total Length
18      2     Identification
20      2     Flags + Fragment Offset
22      1     TTL
23      1     Protocol
              6 = TCP
              17 = UDP
24      2     Header Checksum
26      4     Source IP Address
30      4     Destination IP Address
```

**Critical calculation — IHL (Internet Header Length):**
```python
ihl = (data[14] & 0x0F) * 4  # Bottom 4 bits × 4
ip_end = 14 + ihl             # Points to TCP/UDP header start
```

The IHL field is crucial because IPv4 headers can contain **options** that extend them beyond the standard 20 bytes. If you hardcode offset 34 for TCP (like many tutorials do), you'll misparse packets with IP options.

### TCP Header (20-60 Bytes)

```
Offset       Size  Field
──────────────────────────────
ip_end + 0   2     Source Port
ip_end + 2   2     Destination Port
ip_end + 4   4     Sequence Number
ip_end + 8   4     Acknowledgment Number
ip_end + 12  1     Data Offset (4b) + Reserved (4b)
                   Data Offset = (byte >> 4) * 4
ip_end + 13  1     Flags (SYN, ACK, FIN, RST...)
ip_end + 14  2     Window Size
ip_end + 16  2     Checksum
ip_end + 18  2     Urgent Pointer
```

**Payload offset calculation:**
```python
tcp_data_offset = ((data[tcp_start + 12] >> 4) & 0x0F) * 4
payload_start = tcp_start + tcp_data_offset
payload = data[payload_start:]
```

### UDP Header (Fixed 8 Bytes)

```
Offset       Size  Field
──────────────────────────────
ip_end + 0   2     Source Port
ip_end + 2   2     Destination Port
ip_end + 4   2     Length
ip_end + 6   2     Checksum
ip_end + 8   ...   Payload (DNS, etc.)
```

---

## DPI Engine State Machine

The engine processes packets as a **sequential pipeline** with shared state. The flow table acts as the central state store.

```mermaid
stateDiagram-v2
    [*] --> Idle
    
    Idle --> Processing: process_pcap() called
    
    Processing --> ParsePacket: For each packet
    
    state ParsePacket {
        [*] --> EthernetParse
        EthernetParse --> IPv4Parse: EtherType = 0x0800
        EthernetParse --> Skip: Other EtherType
        IPv4Parse --> TCPParse: Protocol = 6
        IPv4Parse --> UDPParse: Protocol = 17
        IPv4Parse --> Skip: Other Protocol
        TCPParse --> PayloadInspect
        UDPParse --> PayloadInspect
        PayloadInspect --> FlowUpdate
        FlowUpdate --> RuleEval
        RuleEval --> WritePacket: ALLOW
        RuleEval --> DropPacket: BLOCK
    }
    
    ParsePacket --> Processing: Next packet
    Processing --> Complete: All packets processed
    Complete --> [*]
```

### Flow Table Data Structure

```python
# Internal flow representation
flow_key = "192.168.1.100:54321-142.250.185.206:443-TCP"

flows[flow_key] = {
    "src": "192.168.1.100:54321",
    "dst": "142.250.185.206:443",
    "protocol": "HTTPS",        # Upgraded from "TCP" when SNI found
    "domain": "www.youtube.com", # Extracted from SNI
    "app": "YouTube",            # Classified from domain
    "packets": 3,                # Running counter
    "bytes": 450,                # Running counter
    "blocked": False             # Set to True if rules match
}
```

**Protocol Upgrade**: Flows start as `TCP` or `UDP`. When DPI finds a TLS SNI, the protocol is upgraded to `HTTPS`. When an HTTP Host is found, it's upgraded to `HTTP`. DNS queries set `DNS` immediately since the DNS payload is in the first (and only) packet.

---

## Memory Model & Performance Characteristics

### Memory Usage

```
Component            Memory Usage         Notes
─────────────────────────────────────────────────────
PCAP Reader          O(file_size)         Stores all raw bytes
Packet Objects       ~200 bytes/packet    Metadata tuples
Flow Table           ~500 bytes/flow      Hash map entries
Protocol Counters    ~100 bytes           Fixed-size dict
Application Counters ~500 bytes           Dynamic dict
PCAP Writer Buffer   O(filtered_size)     BytesIO accumulator
```

### Performance Bottlenecks

1. **I/O Bound**: Reading the entire PCAP file into memory is the biggest cost
2. **SNI Parsing**: The extension-walking loop in TLS Client Hello is O(extensions), usually < 10
3. **Flow Lookup**: Python dict lookup is O(1) amortized
4. **Rule Matching**: Domain matching uses substring search — O(rules × domain_length)

### Throughput Benchmarks (Approximate)

| PCAP Size | Packets | Processing Time | Throughput |
|---|---|---|---|
| 7 KB | 77 | < 10ms | ~7,700 pps |
| 1 MB | ~10,000 | ~1s | ~10,000 pps |
| 100 MB | ~1,000,000 | ~100s | ~10,000 pps |

---

## Web Server Architecture

### Request Handling Flow

```mermaid
flowchart TD
    REQ["Incoming HTTP Request"] --> METHOD{"Request<br/>Method?"}
    
    METHOD -->|"GET"| PATH_CHECK{"URL Path?"}
    METHOD -->|"POST"| API_CHECK{"URL Path?"}
    
    PATH_CHECK -->|"/"| SERVE_HTML["Serve index.html"]
    PATH_CHECK -->|"/index.css"| SERVE_CSS["Serve index.css"]
    PATH_CHECK -->|"/app.js"| SERVE_JS["Serve app.js"]
    PATH_CHECK -->|"/api/download"| SERVE_PCAP["Serve last<br/>filtered PCAP"]
    PATH_CHECK -->|"Other"| NOT_FOUND["404 Not Found"]
    
    API_CHECK -->|"/api/process"| PROCESS_START["Read body bytes"]
    API_CHECK -->|"Other"| NOT_FOUND
    
    PROCESS_START --> PARSE_RULES["Parse rules from<br/>X-AetherGuard-Rules header"]
    PARSE_RULES --> INIT_ENGINE["Create AetherGuardEngine<br/>with rules"]
    INIT_ENGINE --> RUN_DPI["process_pcap(bytes)"]
    RUN_DPI --> RETURN_JSON["Return JSON stats<br/>with 200 OK"]
    
    style SERVE_HTML fill:#2d1b69,stroke:#8a2be2,color:#fff
    style RUN_DPI fill:#2d1b69,stroke:#00ffff,color:#fff
    style NOT_FOUND fill:#4a0000,stroke:#ff1744,color:#fff
```

### HTTP/1.0 Override

A subtle but critical implementation detail — the server overrides `protocol_version` to HTTP/1.0:

```python
class AetherGuardServer(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"  # Prevents keep-alive hanging
```

**Why?** Python's `BaseHTTPRequestHandler` with HTTP/1.1 uses persistent connections (keep-alive) by default. Since the server is single-threaded, a keep-alive connection blocks all other requests until the browser closes it. HTTP/1.0 forces the connection to close after each response, allowing the single thread to serve the next request immediately.

### CORS Headers

The server injects permissive CORS headers on every response:
```python
self.send_header("Access-Control-Allow-Origin", "*")
```

This allows the dashboard to be served from any origin during development (e.g., `file://` protocol or a different port).

---

## Security Considerations

### What AetherGuard Can Detect

| Threat Type | Detection Method |
|---|---|
| DNS-based filtering bypass | Inspects DNS query payloads, not just port numbers |
| SNI-based access control | Reads the actual TLS ClientHello before encryption begins |
| Unauthorized HTTP traffic | Identifies HTTP Host headers for plain-text traffic |
| IP-based threat blocking | Matches source/destination IPs against blocklists |

### Known Limitations

| Limitation | Explanation |
|---|---|
| **ECH (Encrypted Client Hello)** | Future TLS versions may encrypt the SNI field, preventing extraction |
| **DNS over HTTPS (DoH)** | DNS queries over HTTPS port 443 look like regular HTTPS traffic |
| **VPN/Tunnel traffic** | Encapsulated traffic hides inner protocol layers |
| **Packet fragmentation** | The engine doesn't reassemble fragmented IP packets |
| **IPv6** | Only IPv4 (EtherType 0x0800) is currently supported |

---

<div align="center">

*This document is part of the AetherGuard-DPI project.*

**[← Back to README](../README.md)**

</div>
