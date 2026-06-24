<div align="center">

# 🛡️ AetherGuard-DPI

### High-Performance Deep Packet Inspection & Network Security Engine

[![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://python.org)
[![JavaScript](https://img.shields.io/badge/JavaScript-ES6+-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)](https://developer.mozilla.org/en-US/docs/Web/JavaScript)
[![License](https://img.shields.io/badge/License-MIT-00C853?style=for-the-badge)](LICENSE)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-8A2BE2?style=for-the-badge)]()

*A pure Python + Vanilla JS implementation of a Deep Packet Inspection system that reads raw network captures, dissects protocol layers byte-by-byte, identifies applications through TLS SNI / HTTP Host / DNS analysis, and filters traffic through configurable security rules — all with zero external dependencies.*

---

![AetherGuard Dashboard](docs/dashboard.png)

</div>

---

## 📑 Table of Contents

1. [What is Deep Packet Inspection?](#-what-is-deep-packet-inspection)
2. [What Does AetherGuard Do?](#-what-does-aetherguard-do)
3. [System Architecture](#-system-architecture)
4. [How a Packet Travels Through the Engine](#-how-a-packet-travels-through-the-engine)
5. [The Network Stack — Layer by Layer](#-the-network-stack--layer-by-layer)
6. [Deep Inspection Techniques](#-deep-inspection-techniques)
7. [The Filtering & Rules Engine](#-the-filtering--rules-engine)
8. [Web Dashboard Architecture](#-web-dashboard-architecture)
9. [Project Structure](#-project-structure)
10. [Getting Started](#-getting-started)
11. [CLI Reference](#-cli-reference)
12. [REST API Reference](#-rest-api-reference)
13. [Supported Applications](#-supported-applications)
14. [Technical Skills Demonstrated](#-technical-skills-demonstrated)

---

## 🔍 What is Deep Packet Inspection?

**Deep Packet Inspection (DPI)** is a network analysis technique that goes beyond reading packet headers. While a standard firewall only checks *where* a packet is going (IP + Port), DPI opens the packet and reads *what's inside* the payload.

```
Standard Firewall:    Reads the envelope  →  "To: 142.250.185.206, Port 443"
Deep Packet Inspector: Opens the letter    →  "Visiting: www.youtube.com"
```

### Real-World Applications

| Use Case | How DPI is Used |
|---|---|
| **ISP Traffic Shaping** | Throttle BitTorrent, prioritize VoIP |
| **Enterprise Security** | Block social media on corporate networks |
| **Parental Controls** | Filter inappropriate websites by domain |
| **Intrusion Detection** | Detect malware signatures in payloads |
| **Network Analytics** | Monitor which applications consume bandwidth |

AetherGuard implements the **application identification** and **traffic filtering** aspects of DPI, reading actual TLS handshakes and HTTP headers to identify which service each connection belongs to.

---

## 🎯 What Does AetherGuard Do?

AetherGuard reads a **.pcap** network capture file (the format used by Wireshark), processes every packet through a multi-stage inspection pipeline, and produces:

1. **A filtered .pcap** — with blocked packets removed
2. **A traffic analytics report** — protocol breakdown, application identification, flow tracking
3. **An interactive web dashboard** — real-time visualization of all results

```mermaid
graph LR
    A["📁 Input PCAP<br/>(Wireshark Capture)"] --> B["🛡️ AetherGuard<br/>DPI Engine"]
    B --> C["📁 Filtered PCAP<br/>(Blocked Packets Removed)"]
    B --> D["📊 Analytics Report<br/>(JSON / Markdown)"]
    B --> E["🖥️ Web Dashboard<br/>(Interactive UI)"]
    
    style A fill:#1a1a2e,stroke:#8a2be2,color:#fff
    style B fill:#8a2be2,stroke:#fff,color:#fff
    style C fill:#1a1a2e,stroke:#00e676,color:#fff
    style D fill:#1a1a2e,stroke:#00ffff,color:#fff
    style E fill:#1a1a2e,stroke:#ff1744,color:#fff
```

---

## 🏗️ System Architecture

AetherGuard has two operational modes — **CLI Mode** for headless batch processing, and **Server Mode** which launches a web dashboard.

### High-Level Architecture

```mermaid
graph TB
    subgraph "Input Layer"
        PCAP["📁 PCAP File<br/>(Binary Network Capture)"]
        UPLOAD["📤 Browser Upload<br/>(Web Dashboard)"]
    end
    
    subgraph "Core Engine (Python)"
        READER["📖 PCAP Reader<br/>Binary struct unpacking"]
        PARSER["🔬 Protocol Parser<br/>Ethernet → IP → TCP/UDP"]
        DPI["🔍 DPI Inspector<br/>SNI · HTTP Host · DNS"]
        FLOW["🔗 Flow Tracker<br/>5-Tuple State Machine"]
        RULES["🛡️ Rules Engine<br/>IP · Domain · App Blocking"]
        WRITER["✍️ PCAP Writer<br/>Binary struct packing"]
    end
    
    subgraph "Output Layer"
        FILTERED["📁 Filtered PCAP"]
        REPORT["📊 JSON/MD Report"]
        DASHBOARD["🖥️ Web Dashboard"]
    end
    
    PCAP --> READER
    UPLOAD --> READER
    READER --> PARSER
    PARSER --> DPI
    DPI --> FLOW
    FLOW --> RULES
    RULES -->|"✅ ALLOW"| WRITER
    RULES -->|"❌ DROP"| DROPPED["🗑️ Dropped"]
    WRITER --> FILTERED
    FLOW --> REPORT
    FLOW --> DASHBOARD
    
    style READER fill:#2d1b69,stroke:#8a2be2,color:#fff
    style PARSER fill:#2d1b69,stroke:#8a2be2,color:#fff
    style DPI fill:#2d1b69,stroke:#00ffff,color:#fff
    style FLOW fill:#2d1b69,stroke:#00ffff,color:#fff
    style RULES fill:#2d1b69,stroke:#ff1744,color:#fff
    style WRITER fill:#2d1b69,stroke:#00e676,color:#fff
    style DROPPED fill:#4a0000,stroke:#ff1744,color:#fff
```

### Server Mode Architecture

In server mode, AetherGuard spins up a built-in HTTP server (using Python's `http.server` — no Flask/Django needed) that serves the web dashboard and exposes a REST API:

```mermaid
graph LR
    subgraph "Browser"
        HTML["index.html"]
        CSS["index.css"]
        JS["app.js"]
    end
    
    subgraph "Python HTTP Server (Port 8000)"
        GET_STATIC["GET /<br/>Serve Static Files"]
        POST_PROCESS["POST /api/process<br/>Run DPI Engine"]
        GET_DOWNLOAD["GET /api/download<br/>Serve Filtered PCAP"]
    end
    
    subgraph "DPI Engine"
        ENGINE["AetherGuardEngine"]
    end
    
    HTML --> GET_STATIC
    JS -->|"Upload PCAP + Rules"| POST_PROCESS
    POST_PROCESS --> ENGINE
    ENGINE -->|"JSON Stats"| JS
    JS -->|"Download Click"| GET_DOWNLOAD
    
    style ENGINE fill:#8a2be2,stroke:#fff,color:#fff
    style POST_PROCESS fill:#2d1b69,stroke:#00ffff,color:#fff
```

---

## 🚶 How a Packet Travels Through the Engine

This is the complete lifecycle of a single packet from raw binary bytes to a forward/drop decision:

```mermaid
flowchart TD
    START(["📦 Raw Packet Bytes<br/>from PCAP File"]) --> ETH{"Parse Ethernet<br/>Header (14 bytes)"}
    
    ETH -->|"EtherType = 0x0800"| IPV4["Parse IPv4 Header<br/>Extract: Src IP, Dst IP, Protocol"]
    ETH -->|"Other EtherType"| SKIP["⏭️ Skip Packet"]
    
    IPV4 -->|"Protocol = 6 (TCP)"| TCP["Parse TCP Header<br/>Extract: Src Port, Dst Port, Flags"]
    IPV4 -->|"Protocol = 17 (UDP)"| UDP["Parse UDP Header<br/>Extract: Src Port, Dst Port"]
    IPV4 -->|"Other Protocol"| COUNT["Count as OTHER"]
    
    TCP -->|"Dst Port = 443"| TLS_CHECK{"Payload > 5 bytes?"}
    TCP -->|"Dst Port = 80"| HTTP_CHECK{"Starts with<br/>HTTP method?"}
    TCP -->|"Other Port"| FLOW_TRACK
    
    UDP -->|"Port 53"| DNS["🧬 Parse DNS<br/>Extract Query Domain"]
    UDP -->|"Other Port"| FLOW_TRACK
    
    TLS_CHECK -->|"Yes"| SNI["🔐 Parse TLS Client Hello<br/>Extract SNI Hostname"]
    TLS_CHECK -->|"No"| FLOW_TRACK
    
    HTTP_CHECK -->|"Yes"| HOST["🌐 Parse HTTP Headers<br/>Extract Host Value"]
    HTTP_CHECK -->|"No"| FLOW_TRACK
    
    SNI --> CLASSIFY["🏷️ Classify Application<br/>(youtube → YouTube)"]
    HOST --> CLASSIFY
    DNS --> CLASSIFY
    
    CLASSIFY --> FLOW_TRACK["🔗 Update Flow Table<br/>(5-Tuple Lookup)"]
    COUNT --> FLOW_TRACK
    
    FLOW_TRACK --> RULE_CHECK{"🛡️ Check Rules<br/>IP? App? Domain?"}
    
    RULE_CHECK -->|"Match Found"| DROP["❌ DROP<br/>Increment blocked counter"]
    RULE_CHECK -->|"No Match"| FORWARD["✅ FORWARD<br/>Write to output PCAP"]
    
    style START fill:#1a1a2e,stroke:#8a2be2,color:#fff
    style SNI fill:#00363a,stroke:#00ffff,color:#fff
    style HOST fill:#00363a,stroke:#00ffff,color:#fff
    style DNS fill:#00363a,stroke:#00ffff,color:#fff
    style CLASSIFY fill:#1b2a4a,stroke:#2979ff,color:#fff
    style DROP fill:#4a0000,stroke:#ff1744,color:#fff
    style FORWARD fill:#003300,stroke:#00e676,color:#fff
    style FLOW_TRACK fill:#2d1b69,stroke:#8a2be2,color:#fff
```

---

## 📶 The Network Stack — Layer by Layer

Every network packet is a series of **nested headers**, like layers of an onion. AetherGuard peels each layer to reach the application data inside.

### Packet Structure (Binary Layout)

```
┌─────────────────────────────────────────────────────────────────────┐
│                    ETHERNET FRAME (Layer 2)                         │
│  ┌───────────────┬───────────────┬────────────┐                     │
│  │ Dst MAC (6B)  │ Src MAC (6B)  │ Type (2B)  │                     │
│  └───────────────┴───────────────┴────────────┘                     │
│  ┌─────────────────────────────────────────────────────────────┐    │
│  │                    IPv4 HEADER (Layer 3)                     │    │
│  │  ┌─────────┬─────┬──────────┬──────────┬──────────────────┐ │    │
│  │  │ IHL (1B)│ ... │ Proto(1B)│ SrcIP(4B)│   DstIP (4B)     │ │    │
│  │  └─────────┴─────┴──────────┴──────────┴──────────────────┘ │    │
│  │  ┌─────────────────────────────────────────────────────┐     │    │
│  │  │            TCP/UDP HEADER (Layer 4)                  │     │    │
│  │  │  ┌───────────┬───────────┬────────────────────────┐  │     │    │
│  │  │  │ SrcPort(2)│ DstPort(2)│ Flags/Length/etc.       │  │     │    │
│  │  │  └───────────┴───────────┴────────────────────────┘  │     │    │
│  │  │  ┌─────────────────────────────────────────────┐      │     │    │
│  │  │  │          PAYLOAD (Layer 7)                   │      │     │    │
│  │  │  │  TLS Client Hello / HTTP Request / DNS Query │      │     │    │
│  │  │  └─────────────────────────────────────────────┘      │     │    │
│  │  └─────────────────────────────────────────────────────┘     │    │
│  └─────────────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────────────┘
```

### How AetherGuard Reads Each Layer

| Layer | Protocol | What AetherGuard Extracts | Python Method |
|---|---|---|---|
| **Layer 2** | Ethernet | Source/Dest MAC addresses, EtherType (`0x0800` = IPv4) | `struct.unpack("!H", data[12:14])` |
| **Layer 3** | IPv4 | Source IP, Destination IP, Protocol number, Header Length (IHL) | `data[ip_offset+12:ip_offset+16]` for source IP |
| **Layer 4** | TCP | Source Port, Dest Port, Data Offset (header length), Flags | `struct.unpack("!H", data[tcp_offset:tcp_offset+2])` |
| **Layer 4** | UDP | Source Port, Dest Port, Length | `struct.unpack("!H", data[udp_offset:udp_offset+2])` |
| **Layer 7** | TLS | SNI hostname from Client Hello extensions | Custom binary walker |
| **Layer 7** | HTTP | `Host:` header value from request headers | Text line parsing |
| **Layer 7** | DNS | Query domain name from label-encoded QNAME | Label decoder loop |

### The 5-Tuple — How Connections Are Tracked

Every network connection is uniquely identified by 5 values called the **5-tuple**:

```
┌──────────────────────────────────────────────────────────────┐
│                    FIVE-TUPLE (Flow Key)                      │
├──────────────┬───────────────────┬────────────────────────────┤
│ Field        │ Example           │ Purpose                    │
├──────────────┼───────────────────┼────────────────────────────┤
│ Source IP    │ 192.168.1.100     │ Who is sending             │
│ Dest IP      │ 142.250.185.206   │ Where it's going           │
│ Source Port  │ 54321             │ Sender's app identifier    │
│ Dest Port    │ 443               │ Service (443 = HTTPS)      │
│ Protocol     │ TCP (6)           │ Transport protocol         │
└──────────────┴───────────────────┴────────────────────────────┘
```

All packets sharing the same 5-tuple belong to the **same connection**. If AetherGuard blocks a flow, every subsequent packet with that 5-tuple is also dropped.

---

## 🔐 Deep Inspection Techniques

### 1. TLS SNI Extraction (HTTPS — Port 443)

Even though HTTPS traffic is encrypted, the very first message — the **TLS Client Hello** — is sent in plaintext. It contains the **Server Name Indication (SNI)**, which tells the server which website the client wants to visit.

```mermaid
sequenceDiagram
    participant Browser
    participant Server
    
    Note over Browser,Server: TLS Handshake (Unencrypted)
    Browser->>Server: Client Hello<br/>SNI: "www.youtube.com" 🔍
    Server->>Browser: Server Hello + Certificate
    
    Note over Browser,Server: Key Exchange
    Browser->>Server: Key Exchange
    
    Note over Browser,Server: Encrypted Channel Established
    Browser-->>Server: 🔒 Encrypted Application Data
    Server-->>Browser: 🔒 Encrypted Application Data
```

**AetherGuard's extraction process:**

```
TLS Record Layer:
  Byte [0]     = 0x16          → Content Type: Handshake ✓
  Bytes [1-2]  = 0x0301        → Version: TLS 1.0 ✓
  Bytes [3-4]  = Record Length

Handshake Layer:
  Byte [5]     = 0x01          → Type: Client Hello ✓
  Bytes [6-8]  = Handshake Length

Client Hello Body:
  Bytes [9-10]  = Client Version
  Bytes [11-42] = Random (32 bytes)          ← Skip
  Byte  [43]    = Session ID Length (N)      ← Skip N bytes
  Next 2 bytes  = Cipher Suites Length (M)   ← Skip M bytes
  Next byte     = Compression Length (K)     ← Skip K bytes

Extensions:
  For each extension:
    Type (2 bytes) + Length (2 bytes) + Data
    
    If Type == 0x0000 (SNI Extension):
      SNI List Length → SNI Type → SNI Length → HOSTNAME STRING 🎯
```

### 2. HTTP Host Extraction (Port 80)

For unencrypted HTTP traffic, AetherGuard scans the TCP payload for standard HTTP request methods and parses the `Host` header:

```
GET /index.html HTTP/1.1\r\n
Host: www.example.com         ← AetherGuard extracts this
User-Agent: Mozilla/5.0\r\n
Accept: */*\r\n
\r\n
```

### 3. DNS Query Domain Extraction (Port 53)

DNS query domains are encoded with **label notation** — each label is preceded by its length byte, and the sequence ends with a null byte `0x00`:

```
Domain: www.youtube.com

Binary encoding:
  [03] w w w [07] y o u t u b e [03] c o m [00]
   ↑ length    ↑ length             ↑ length  ↑ terminator

AetherGuard reads each length-prefixed label and joins them with dots.
```

---

## 🛡️ The Filtering & Rules Engine

AetherGuard supports three types of blocking rules that are evaluated on every packet:

```mermaid
flowchart LR
    PACKET["Incoming<br/>Packet"] --> IP_CHECK{"Source or Dest IP<br/>in Blocked IPs?"}
    IP_CHECK -->|"Yes"| BLOCK["❌ BLOCK"]
    IP_CHECK -->|"No"| APP_CHECK{"Detected App<br/>in Blocked Apps?"}
    APP_CHECK -->|"Yes"| BLOCK
    APP_CHECK -->|"No"| DOMAIN_CHECK{"Domain contains<br/>Blocked Substring?"}
    DOMAIN_CHECK -->|"Yes"| BLOCK
    DOMAIN_CHECK -->|"No"| ALLOW["✅ ALLOW"]
    
    style BLOCK fill:#4a0000,stroke:#ff1744,color:#fff
    style ALLOW fill:#003300,stroke:#00e676,color:#fff
```

| Rule Type | Example | What It Blocks |
|---|---|---|
| **IP Block** | `192.168.1.50` | All packets from/to this IP address |
| **App Block** | `YouTube` | Any flow identified as YouTube (via SNI/Host/DNS) |
| **Domain Block** | `tiktok.com` | Any flow whose hostname contains this substring |

Rules can be configured via CLI flags, the web dashboard, or sent as JSON through the API.

---

## 🖥️ Web Dashboard Architecture

The dashboard is a single-page application built with vanilla HTML/CSS/JS — no React, no Vue, no build tools. It communicates with the Python backend through a simple REST API.

### Data Flow

```mermaid
sequenceDiagram
    participant User
    participant Browser as Browser (HTML/JS)
    participant Server as Python Server
    participant Engine as DPI Engine
    
    User->>Browser: Drop PCAP file
    Browser->>Browser: Read file as ArrayBuffer
    Browser->>Server: POST /api/process<br/>Body: PCAP bytes<br/>Header: X-AetherGuard-Rules (JSON)
    Server->>Engine: Initialize engine with rules
    Server->>Engine: process_pcap(bytes)
    Engine->>Engine: Parse all packets<br/>Extract protocols<br/>Track flows<br/>Apply rules
    Engine-->>Server: Return stats JSON + filtered bytes
    Server-->>Browser: 200 OK — JSON response
    Browser->>Browser: Render dashboard cards<br/>Render protocol chart<br/>Render flow table
    
    User->>Browser: Click "Download Filtered"
    Browser->>Server: GET /api/download
    Server-->>Browser: Binary PCAP file download
```

### Dashboard Views

| View | Description |
|---|---|
| **📊 Dashboard** | Stat cards (total/forwarded/blocked packets), protocol ratio bar chart, top detected applications list, recent blocked flow log |
| **🛡️ Filtering Rules** | Form to add new IP/Domain/App blocking rules, list of active rules with delete buttons |
| **🔌 Connections Table** | Searchable, filterable table of all tracked flows — source, destination, protocol, SNI/hostname, app identity, volume, and block status |

---

## 📁 Project Structure

```
AetherGuard-DPI/
│
├── aetherguard.py           # 🧠 Core engine — everything in one file
│   ├── PCAPReader           #    Binary PCAP parser (struct.unpack)
│   ├── PCAPWriter           #    Binary PCAP writer (struct.pack)
│   ├── SNIExtractor         #    TLS Client Hello → SNI hostname
│   ├── HTTPHostExtractor    #    HTTP request → Host header
│   ├── DNSExtractor         #    DNS query → domain name
│   ├── FilteringRules       #    IP / Domain / App rule matching
│   ├── AetherGuardEngine    #    Main processing pipeline
│   ├── AetherGuardServer    #    Built-in HTTP server & API
│   └── CLI runner           #    argparse-based command interface
│
├── index.html               # 🖥️ Dashboard layout (semantic HTML5)
├── index.css                # 🎨 Dark glassmorphism theme (CSS3)
├── app.js                   # ⚡ Dashboard logic (vanilla ES6)
│
├── generate_test_pcap.py    # 🧪 Mock traffic generator
├── test_dpi.pcap            # 📦 Sample capture with 77 packets
│
├── docs/
│   └── dashboard.png        # 📸 Dashboard screenshot
│
├── .gitignore
└── README.md                # 📖 This file
```

---

## 🚀 Getting Started

### Prerequisites

- **Python 3.8+** (no pip packages needed — zero dependencies)
- A modern web browser (for the dashboard)

### 1. Clone the Repository

```bash
git clone https://github.com/AdarshGzz/AetherGuard-DPI-.git
cd AetherGuard-DPI-
```

### 2. Generate Test Data

```bash
python3 generate_test_pcap.py
```

This creates `test_dpi.pcap` containing mock TLS connections to Google, YouTube, Facebook, Netflix, TikTok, and more — plus HTTP requests, DNS queries, and traffic from a "blocked" IP.

### 3. Launch the Web Dashboard

```bash
python3 aetherguard.py --server
```

Open **http://localhost:8000** in your browser. Upload `test_dpi.pcap` through the interface.

### 4. Run in CLI Mode

```bash
python3 aetherguard.py test_dpi.pcap output.pcap \
    --block-app YouTube \
    --block-ip 192.168.1.50 \
    --block-domain tiktok.com \
    --export-json report.json \
    --export-markdown report.md
```

---

## 💻 CLI Reference

```
usage: aetherguard.py [-h] [--server] [--port PORT]
                      [--block-ip IP] [--block-domain DOMAIN]
                      [--block-app APP] [--export-json FILE]
                      [--export-markdown FILE]
                      [input_pcap] [output_pcap]
```

| Flag | Description |
|---|---|
| `input_pcap` | Path to the input .pcap capture file |
| `output_pcap` | Output path for filtered packet stream |
| `--server` | Launch the web dashboard (ignores input/output args) |
| `--port PORT` | Server port (default: `8000`) |
| `--block-ip IP` | Block traffic from/to this IP (repeatable) |
| `--block-app APP` | Block a named application (repeatable) |
| `--block-domain DOM` | Block domains containing this substring (repeatable) |
| `--export-json FILE` | Write stats to a JSON file |
| `--export-markdown FILE` | Write a formatted Markdown summary |

---

## 🌐 REST API Reference

When running in server mode, these endpoints are available:

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Serve the web dashboard HTML |
| `GET` | `/index.css` | Serve the stylesheet |
| `GET` | `/app.js` | Serve the frontend JavaScript |
| `POST` | `/api/process` | Process a PCAP file with rules |
| `GET` | `/api/download` | Download the last filtered PCAP |

### POST `/api/process`

**Request:**
- `Content-Type: application/octet-stream`
- `X-AetherGuard-Rules`: JSON array of rules
- Body: Raw PCAP binary bytes

```json
// X-AetherGuard-Rules header value:
[
  { "type": "app", "value": "YouTube" },
  { "type": "ip", "value": "192.168.1.50" },
  { "type": "domain", "value": "tiktok.com" }
]
```

**Response:** JSON object with `stats`, `protocols`, `apps`, and `flows` arrays.

---

## 📱 Supported Applications

AetherGuard identifies applications by matching domain names against a signature database:

| Application | Matched Keywords |
|---|---|
| Google | `google`, `gstatic`, `gmail`, `googleapis` |
| YouTube | `youtube`, `ytimg`, `ggpht` |
| Facebook | `facebook`, `fbcdn`, `messenger` |
| Instagram | `instagram`, `cdninstagram` |
| Twitter/X | `twitter`, `twimg`, `x.com` |
| Netflix | `netflix`, `nflxso`, `nflxvideo` |
| Amazon | `amazon`, `media-amazon`, `aws` |
| Microsoft | `microsoft`, `windows`, `office`, `bing` |
| Apple | `apple`, `icloud`, `itunes` |
| WhatsApp | `whatsapp`, `wa.me` |
| Telegram | `telegram`, `t.me` |
| TikTok | `tiktok`, `byteoversea`, `ibyteimg` |
| Spotify | `spotify`, `scdn` |
| Zoom | `zoom`, `zoom.us` |
| Discord | `discord`, `discordapp` |
| GitHub | `github`, `githubusercontent` |

---

## 🧠 Technical Skills Demonstrated

This project demonstrates proficiency in the following areas:

| Skill Area | What's Demonstrated |
|---|---|
| **Binary Data Processing** | Parsing raw bytes with `struct.unpack`, handling endianness, computing dynamic offsets |
| **Network Protocol Engineering** | Understanding of Ethernet, IPv4, TCP, UDP headers at the byte level |
| **Security & Cryptography** | TLS handshake internals, SNI extraction before encryption begins |
| **Stateful Flow Tracking** | 5-tuple based connection state management using hash maps |
| **API Design** | RESTful HTTP endpoints, custom headers for metadata, binary request/response handling |
| **Frontend Engineering** | Responsive SPA with glassmorphism design, dynamic data rendering, search/filter UX |
| **Full-Stack Integration** | Python backend + JS frontend communicating over HTTP, zero framework overhead |
| **Zero-Dependency Architecture** | Entire system built using only Python stdlib and vanilla JavaScript |

---

<div align="center">

**Built with ❤️ by [Adarsh](https://github.com/AdarshGzz)**

*If you found this useful, consider giving it a ⭐*

</div>
