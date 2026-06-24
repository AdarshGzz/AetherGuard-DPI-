#!/usr/bin/env python3
"""
AetherGuard-DPI: High-Performance Network Security & Deep Packet Inspection Engine.
A pure Python, zero-dependency implementation of a multi-threaded capable DPI system.
Supports binary PCAP parsing, protocol extraction, TLS SNI / HTTP Host inspection,
traffic filtering, and an interactive Web API/Dashboard.
"""

import sys
import os
import struct
import socket
import json
import argparse
from http.server import HTTPServer, BaseHTTPRequestHandler
import urllib.parse
from io import BytesIO

# =============================================================================
# Core Network Protocol Parsers (Binary Struct Logic)
# =============================================================================

def format_mac(mac_bytes):
    return ":".join(f"{b:02x}" for b in mac_bytes)

def format_ip(ip_bytes):
    return ".".join(str(b) for b in ip_bytes)

def parse_ip_to_uint32(ip_str):
    try:
        return struct.unpack("!I", socket.inet_aton(ip_str))[0]
    except Exception:
        return 0

class PCAPReader:
    def __init__(self, filename_or_bytes):
        if isinstance(filename_or_bytes, bytes):
            self.file = BytesIO(filename_or_bytes)
        else:
            self.file = open(filename_or_bytes, 'rb')
            
        # Read global header (24 bytes)
        global_header = self.file.read(24)
        if len(global_header) < 24:
            raise ValueError("Invalid PCAP file: Global header truncated.")
            
        # Parse magic number to determine endianness
        magic = struct.unpack("<I", global_header[:4])[0]
        if magic == 0xa1b2c3d4:
            self.endian = "<"  # Little endian
        elif magic == 0xd4c3b2a1:
            self.endian = ">"  # Big endian
        else:
            # Try big endian parse
            magic = struct.unpack(">I", global_header[:4])[0]
            if magic == 0xa1b2c3d4:
                self.endian = ">"
            else:
                raise ValueError(f"Unsupported PCAP magic number: {hex(magic)}")
                
        # Parse remainder of global header
        self.magic_number, self.version_major, self.version_minor, \
        self.thiszone, self.sigfigs, self.snaplen, self.network = \
            struct.unpack(f"{self.endian}IHHIIII", global_header)
            
        if self.network != 1:  # Ethernet
            raise ValueError(f"Unsupported Link-Layer Header Type: {self.network}. Only Ethernet (1) is supported.")

    def read_packet(self):
        # Read packet header (16 bytes)
        header_bytes = self.file.read(16)
        if len(header_bytes) < 16:
            return None  # End of file
            
        ts_sec, ts_usec, incl_len, orig_len = struct.unpack(f"{self.endian}IIII", header_bytes)
        
        # Read packet data
        data_bytes = self.file.read(incl_len)
        if len(data_bytes) < incl_len:
            return None  # Truncated packet
            
        return {
            'ts_sec': ts_sec,
            'ts_usec': ts_usec,
            'incl_len': incl_len,
            'orig_len': orig_len,
            'data': data_bytes
        }

    def close(self):
        self.file.close()


class PCAPWriter:
    def __init__(self, output_bytes_io, endian="<", snaplen=65535, network=1):
        self.file = output_bytes_io
        self.endian = endian
        # Write global header
        header = struct.pack(f"{self.endian}IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, snaplen, network)
        self.file.write(header)

    def write_packet(self, ts_sec, ts_usec, data):
        incl_len = len(data)
        orig_len = incl_len
        header = struct.pack(f"{self.endian}IIII", ts_sec, ts_usec, incl_len, orig_len)
        self.file.write(header)
        self.file.write(data)


# =============================================================================
# DPI Engine: TLS SNI, HTTP Host, and DNS Extractor
# =============================================================================

class DNSExtractor:
    @staticmethod
    def extract_domain(payload):
        """Extract query domain name from DNS payload (UDP port 53)."""
        if len(payload) < 12:
            return None
            
        # Parse questions count (offset 4, 2 bytes)
        qd_count = struct.unpack("!H", payload[4:6])[0]
        if qd_count == 0:
            return None
            
        # Parse questions section starting at offset 12
        offset = 12
        try:
            labels = []
            while offset < len(payload):
                length = payload[offset]
                if length == 0:
                    offset += 1
                    break
                # Check for label pointers (compression), which shouldn't happen in query QNAME
                # but we guard against it.
                if (length & 0xC0) == 0xC0:
                    break
                offset += 1
                if offset + length > len(payload):
                    return None
                label = payload[offset:offset+length].decode('ascii', errors='ignore')
                labels.append(label)
                offset += length
            return ".".join(labels) if labels else None
        except Exception:
            return None


class HTTPHostExtractor:
    @staticmethod
    def extract_host(payload):
        """Extract HTTP Host header from raw TCP payload."""
        if len(payload) < 16:
            return None
            
        # Quick validation: check if payload starts with common HTTP method
        methods = [b"GET ", b"POST", b"HEAD", b"PUT ", b"CONN", b"OPTI", b"DELE"]
        starts_http = any(payload.startswith(m) for m in methods)
        if not starts_http:
            return None
            
        try:
            text = payload.decode('utf-8', errors='ignore')
            lines = text.split("\r\n")
            for line in lines:
                if line.lower().startswith("host:"):
                    host = line[5:].strip()
                    # Strip port if present (e.g. example.com:80)
                    if ":" in host:
                        host = host.split(":")[0]
                    return host
            return None
        except Exception:
            return None


class SNIExtractor:
    @staticmethod
    def extract_sni(payload):
        """Extract Server Name Indication (SNI) from TLS Client Hello packet."""
        if len(payload) < 43:
            return None
            
        # 1. Verify TLS Record Header
        content_type = payload[0]
        if content_type != 0x16:  # Handshake record
            return None
            
        version_major = payload[1]
        version_minor = payload[2]
        # TLS 1.0 (0x0301) to TLS 1.3 (0x0304)
        if version_major != 3 or version_minor < 1 or version_minor > 4:
            return None
            
        # 2. Verify Handshake Layer (starts at offset 5)
        handshake_type = payload[5]
        if handshake_type != 0x01:  # Client Hello
            return None
            
        # 3. Skip to Extensions
        offset = 43  # Start of Client Hello Body (excluding record and handshake headers)
        # Skip Session ID
        if offset >= len(payload): return None
        session_id_len = payload[offset]
        offset += 1 + session_id_len
        
        # Skip Cipher Suites
        if offset + 2 > len(payload): return None
        cipher_len = struct.unpack("!H", payload[offset:offset+2])[0]
        offset += 2 + cipher_len
        
        # Skip Compression Methods
        if offset >= len(payload): return None
        compression_len = payload[offset]
        offset += 1 + compression_len
        
        # Read Extensions Length
        if offset + 2 > len(payload): return None
        extensions_len = struct.unpack("!H", payload[offset:offset+2])[0]
        offset += 2
        
        # Parse Extensions
        extensions_end = offset + extensions_len
        if extensions_end > len(payload):
            extensions_end = len(payload)
            
        while offset + 4 <= extensions_end:
            ext_type = struct.unpack("!H", payload[offset:offset+2])[0]
            ext_len = struct.unpack("!H", payload[offset+2:offset+4])[0]
            offset += 4
            
            if ext_type == 0x0000:  # SNI extension
                # Parse SNI structure
                if offset + 5 > len(payload):
                    return None
                sni_list_len = struct.unpack("!H", payload[offset:offset+2])[0]
                sni_type = payload[offset+2]
                if sni_type == 0x00:  # Hostname
                    hostname_len = struct.unpack("!H", payload[offset+3:offset+5])[0]
                    if offset + 5 + hostname_len <= len(payload):
                        hostname = payload[offset+5 : offset+5+hostname_len].decode('ascii', errors='ignore')
                        return hostname
                return None
                
            offset += ext_len
            
        return None

# =============================================================================
# App Categories Mapping
# =============================================================================

APP_SIGNATURES = {
    'Google': ['google', 'gstatic', 'gmail', 'googleapis', 'gvt1'],
    'YouTube': ['youtube', 'ytimg', 'ggpht'],
    'Facebook': ['facebook', 'fbcdn', 'messenger', 'fb'],
    'Instagram': ['instagram', 'cdninstagram'],
    'Twitter/X': ['twitter', 'twimg', 'x.com'],
    'Netflix': ['netflix', 'nflxso', 'nflxext', 'nflxvideo'],
    'Amazon': ['amazon', 'media-amazon', 'aws'],
    'Microsoft': ['microsoft', 'windows', 'office', 'live', 'bing', 'msn', 'outlook'],
    'Apple': ['apple', 'icloud', 'itunes', 'mzstatic', 'aaplimg'],
    'WhatsApp': ['whatsapp', 'wa.me'],
    'Telegram': ['telegram', 't.me', 'telegram.org'],
    'TikTok': ['tiktok', 'byteoversea', 'ibyteimg'],
    'Spotify': ['spotify', 'audio-ak', 'scdn'],
    'Zoom': ['zoom', 'zoom.us'],
    'Discord': ['discord', 'discordapp', 'discord.gg'],
    'GitHub': ['github', 'githubusercontent', 'github.com'],
    'Cloudflare': ['cloudflare', 'dns.google']
}

def classify_app_by_domain(domain):
    if not domain:
        return 'UNKNOWN'
    domain_lower = domain.lower()
    for app_name, signatures in APP_SIGNATURES.items():
        for sig in signatures:
            if sig in domain_lower:
                return app_name
    return 'UNKNOWN'


# =============================================================================
# Traffic Filtering Rules Engine
# =============================================================================

class FilteringRules:
    def __init__(self):
        self.blocked_ips = set()
        self.blocked_domains = []  # substring list
        self.blocked_apps = set()

    def add_ip(self, ip):
        if ip:
            self.blocked_ips.add(ip)

    def add_domain(self, domain):
        if domain:
            self.blocked_domains.append(domain.lower())

    def add_app(self, app):
        if app:
            self.blocked_apps.add(app)

    def is_blocked(self, src_ip, dst_ip, domain, app):
        # 1. Check IP rules
        if src_ip in self.blocked_ips or dst_ip in self.blocked_ips:
            return True
            
        # 2. Check App rules
        if app != 'UNKNOWN' and app in self.blocked_apps:
            return True
            
        # 3. Check Domain substring rules
        if domain:
            dom_lower = domain.lower()
            for blocked_dom in self.blocked_domains:
                if blocked_dom in dom_lower:
                    return True
                    
        return False


# =============================================================================
# Core Deep Packet Inspector & Flow Tracker
# =============================================================================

class AetherGuardEngine:
    def __init__(self, rules=None):
        self.rules = rules or FilteringRules()
        self.flows = {}       # 5-tuple -> Flow Dictionary
        self.packets_total = 0
        self.packets_forwarded = 0
        self.packets_dropped = 0
        self.bytes_total = 0
        self.bytes_forwarded = 0
        self.bytes_dropped = 0
        
        self.proto_stats = {'TCP': 0, 'UDP': 0, 'DNS': 0, 'HTTP': 0, 'HTTPS': 0, 'OTHER': 0}
        self.app_stats = {}

    def process_pcap(self, pcap_data_or_path, output_bytes_io=None):
        """Reads a PCAP file, updates flows, filters traffic, and optionally writes output."""
        reader = PCAPReader(pcap_data_or_path)
        writer = None
        
        if output_bytes_io is not None:
            writer = PCAPWriter(output_bytes_io, endian=reader.endian, snaplen=reader.snaplen)

        while True:
            pkt = reader.read_packet()
            if pkt is None:
                break
                
            self.packets_total += 1
            raw_data = pkt['data']
            data_len = len(raw_data)
            self.bytes_total += data_len
            
            # Defaults
            src_ip, dst_ip = '0.0.0.0', '0.0.0.0'
            src_port, dst_port = 0, 0
            protocol = 'OTHER'
            domain = None
            app = 'UNKNOWN'
            has_ip = False
            
            # Parse Ethernet Header (14 bytes)
            if data_len >= 14:
                ethertype = struct.unpack("!H", raw_data[12:14])[0]
                
                # Check for IPv4
                if ethertype == 0x0800:
                    # Parse IPv4 Header (min 20 bytes)
                    ip_offset = 14
                    if data_len >= ip_offset + 20:
                        ihl = raw_data[ip_offset] & 0x0F
                        ip_header_len = ihl * 4
                        proto_byte = raw_data[ip_offset + 9]
                        
                        src_ip_bytes = raw_data[ip_offset + 12 : ip_offset + 16]
                        dst_ip_bytes = raw_data[ip_offset + 16 : ip_offset + 20]
                        src_ip = format_ip(src_ip_bytes)
                        dst_ip = format_ip(dst_ip_bytes)
                        has_ip = True
                        
                        transport_offset = ip_offset + ip_header_len
                        
                        # Parse TCP (Protocol 6)
                        if proto_byte == 6:
                            protocol = 'TCP'
                            self.proto_stats['TCP'] += 1
                            
                            if data_len >= transport_offset + 20:
                                src_port = struct.unpack("!H", raw_data[transport_offset : transport_offset + 2])[0]
                                dst_port = struct.unpack("!H", raw_data[transport_offset + 2 : transport_offset + 4])[0]
                                
                                tcp_len = ((raw_data[transport_offset + 12] >> 4) & 0x0F) * 4
                                payload_offset = transport_offset + tcp_len
                                payload = raw_data[payload_offset:]
                                
                                # Deep Packet Inspection
                                if dst_port == 443 and len(payload) > 5:
                                    # HTTPS SNI
                                    domain = SNIExtractor.extract_sni(payload)
                                    protocol = 'HTTPS'
                                    self.proto_stats['HTTPS'] += 1
                                elif dst_port == 80 and len(payload) > 10:
                                    # HTTP Host
                                    domain = HTTPHostExtractor.extract_host(payload)
                                    protocol = 'HTTP'
                                    self.proto_stats['HTTP'] += 1
                                    
                        # Parse UDP (Protocol 17)
                        elif proto_byte == 17:
                            protocol = 'UDP'
                            self.proto_stats['UDP'] += 1
                            
                            if data_len >= transport_offset + 8:
                                src_port = struct.unpack("!H", raw_data[transport_offset : transport_offset + 2])[0]
                                dst_port = struct.unpack("!H", raw_data[transport_offset + 2 : transport_offset + 4])[0]
                                
                                payload_offset = transport_offset + 8
                                payload = raw_data[payload_offset:]
                                
                                # DNS Query Domain (Port 53)
                                if dst_port == 53 or src_port == 53:
                                    domain = DNSExtractor.extract_domain(payload)
                                    protocol = 'DNS'
                                    self.proto_stats['DNS'] += 1
                                    
            if not has_ip:
                self.proto_stats['OTHER'] += 1

            # Flow tracking
            flow_key = (src_ip, dst_ip, src_port, dst_port, protocol)
            
            if flow_key not in self.flows:
                # If flow doesn't exist, create it
                self.flows[flow_key] = {
                    'src_ip': src_ip,
                    'dst_ip': dst_ip,
                    'src_port': src_port,
                    'dst_port': dst_port,
                    'protocol': protocol,
                    'domain': None,
                    'app': 'UNKNOWN',
                    'packets': 0,
                    'bytes': 0,
                    'blocked': False
                }
                
            flow = self.flows[flow_key]
            flow['packets'] += 1
            flow['bytes'] += data_len
            
            # Update domain/app on flow if detected
            if domain:
                flow['domain'] = domain
                app = classify_app_by_domain(domain)
                flow['app'] = app
                
            # Use current flow classification details
            current_domain = flow['domain']
            current_app = flow['app']
            
            # Apply rules filtering
            is_blocked = False
            if has_ip:
                is_blocked = self.rules.is_blocked(src_ip, dst_ip, current_domain, current_app)
                
            if is_blocked:
                flow['blocked'] = True
                self.packets_dropped += 1
                self.bytes_dropped += data_len
            else:
                self.packets_forwarded += 1
                self.bytes_forwarded += data_len
                if writer:
                    writer.write_packet(pkt['ts_sec'], pkt['ts_usec'], raw_data)
                    
            # Record App statistics
            if current_app != 'UNKNOWN':
                self.app_stats[current_app] = self.app_stats.get(current_app, 0) + 1

        reader.close()
        
        # Prepare stats report dictionary
        report = {
            'stats': {
                'packets_total': self.packets_total,
                'packets_forwarded': self.packets_forwarded,
                'packets_dropped': self.packets_dropped,
                'bytes_total': self.bytes_total,
                'bytes_forwarded': self.bytes_forwarded,
                'bytes_dropped': self.bytes_dropped,
                'drop_rate': (self.packets_dropped / self.packets_total * 100) if self.packets_total > 0 else 0
            },
            'protocols': self.proto_stats,
            'apps': self.app_stats,
            'flows': [
                {
                    'src': f"{f['src_ip']}:{f['src_port']}",
                    'dst': f"{f['dst_ip']}:{f['dst_port']}",
                    'protocol': f['protocol'],
                    'domain': f['domain'] or '',
                    'app': f['app'],
                    'packets': f['packets'],
                    'bytes': f['bytes'],
                    'blocked': f['blocked']
                } for f in self.flows.values()
            ]
        }
        return report

# =============================================================================
# Web UI Assets (Embedded HTML, CSS, JavaScript)
# =============================================================================

HTML_INDEX = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AetherGuard - Deep Packet Inspection Engine</title>
    <link rel="stylesheet" href="/index.css">
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;600;800&family=JetBrains+Mono&display=swap" rel="stylesheet">
</head>
<body>
    <div class="glow-bg"></div>
    <div class="app-container">
        <!-- Sidebar Navigation -->
        <aside class="sidebar">
            <div class="logo">
                <span class="icon">🛡️</span>
                <h1>AetherGuard</h1>
                <span class="badge">DPI Engine v3.0</span>
            </div>
            
            <nav class="nav-menu">
                <button class="nav-btn active" data-target="dashboard-view">📊 Dashboard</button>
                <button class="nav-btn" data-target="rules-view">🛡️ Filtering Rules</button>
                <button class="nav-btn" data-target="flows-view">🔌 Connections Table</button>
            </nav>
            
            <div class="sidebar-footer">
                <p>Status: <span class="status-online">● Online</span></p>
                <p class="tech">Python & JavaScript Core</p>
            </div>
        </aside>

        <!-- Main Workspace -->
        <main class="workspace">
            <header class="top-bar">
                <div class="view-title">
                    <h2 id="current-view-title">System Dashboard</h2>
                    <p id="current-view-desc">Monitor deep packet inspection statistics and analytics.</p>
                </div>
                
                <div class="file-actions">
                    <label for="pcap-upload" class="upload-btn">
                        📥 Upload PCAP File
                    </label>
                    <input type="file" id="pcap-upload" accept=".pcap" style="display: none;">
                    
                    <button id="btn-download" class="download-btn" disabled>
                        💾 Download Filtered PCAP
                    </button>
                </div>
            </header>

            <!-- Dashboard View -->
            <section id="dashboard-view" class="view-panel active">
                <div class="stat-cards-grid">
                    <div class="stat-card">
                        <h3>Total Packets</h3>
                        <div class="value" id="val-total-packets">0</div>
                        <div class="sub-label">Analyzed in pcap</div>
                    </div>
                    <div class="stat-card">
                        <h3>Forwarded Traffic</h3>
                        <div class="value green" id="val-forwarded-packets">0</div>
                        <div class="sub-label" id="val-forwarded-pct">0% of total</div>
                    </div>
                    <div class="stat-card">
                        <h3>Blocked / Dropped</h3>
                        <div class="value red" id="val-blocked-packets">0</div>
                        <div class="sub-label" id="val-blocked-pct">0% drop rate</div>
                    </div>
                    <div class="stat-card">
                        <h3>Active Flow Sessions</h3>
                        <div class="value blue" id="val-active-flows">0</div>
                        <div class="sub-label">Unique 5-tuples tracked</div>
                    </div>
                </div>

                <div class="charts-section">
                    <div class="chart-card">
                        <h3>Protocol Ratios</h3>
                        <div class="chart-container">
                            <div class="bar-chart" id="proto-chart">
                                <!-- Dynamic Render -->
                                <p class="placeholder-text">Upload a PCAP to render metrics.</p>
                            </div>
                        </div>
                    </div>
                    <div class="chart-card">
                        <h3>Top Applications Detected</h3>
                        <div class="chart-container">
                            <div class="app-list" id="app-list-container">
                                <p class="placeholder-text">Upload a PCAP to render metrics.</p>
                            </div>
                        </div>
                    </div>
                </div>
                
                <div class="recent-alerts-card">
                    <h3>Recent Blocked Logs</h3>
                    <div class="blocked-logs-container" id="blocked-logs">
                        <p class="placeholder-text">No packets blocked yet. Configure rules or upload a PCAP.</p>
                    </div>
                </div>
            </section>

            <!-- Rules View -->
            <section id="rules-view" class="view-panel">
                <div class="rules-workspace">
                    <div class="rules-creator">
                        <h3>Add Block Rule</h3>
                        <form id="rule-form" class="rule-form">
                            <div class="form-group">
                                <label for="rule-type">Target Classification</label>
                                <select id="rule-type">
                                    <option value="app">Application (YouTube, Facebook, etc.)</option>
                                    <option value="domain">Domain Name / Hostname Substring</option>
                                    <option value="ip">IP Address (Source or Destination)</option>
                                </select>
                            </div>
                            <div class="form-group">
                                <label for="rule-value">Rule Identifier</label>
                                <input type="text" id="rule-value" placeholder="e.g. YouTube, 192.168.1.1, clickcease" required>
                                <small>App names must match standard signatures. Domains check for substrings.</small>
                            </div>
                            <button type="submit" class="add-rule-btn">➕ Deploy Rule</button>
                        </form>
                    </div>
                    
                    <div class="rules-list-card">
                        <h3>Active Security Rules</h3>
                        <div class="rules-list" id="active-rules-list">
                            <!-- Dynamic Rules -->
                        </div>
                    </div>
                </div>
            </section>

            <!-- Flows View -->
            <section id="flows-view" class="view-panel">
                <div class="flows-controls">
                    <input type="text" id="flow-search" placeholder="🔍 Search flows by IP, Port, App, SNI...">
                    <select id="flow-filter">
                        <option value="all">Show All Connections</option>
                        <option value="blocked">Show Blocked Only</option>
                        <option value="allowed">Show Allowed Only</option>
                    </select>
                </div>
                <div class="table-card">
                    <table class="flow-table">
                        <thead>
                            <tr>
                                <th>Source EndPoint</th>
                                <th>Destination EndPoint</th>
                                <th>Protocol</th>
                                <th>SNI / Hostname</th>
                                <th>App Identity</th>
                                <th>Volume (Packets / Bytes)</th>
                                <th>Action</th>
                            </tr>
                        </thead>
                        <tbody id="flow-table-body">
                            <tr>
                                <td colspan="7" class="placeholder-cell">No PCAP analysis available. Please upload a PCAP file above.</td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </section>
        </main>
    </div>
    
    <div id="loader" class="loader-overlay">
        <div class="spinner"></div>
        <p>AetherGuard is running Deep Packet Inspection...</p>
    </div>

    <script src="/app.js"></script>
</body>
</html>
"""

CSS_INDEX = """* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
}

:root {
    --bg-dark: #0a0b10;
    --sidebar-bg: rgba(18, 19, 28, 0.85);
    --workspace-bg: rgba(11, 12, 19, 0.7);
    --card-bg: rgba(22, 23, 34, 0.6);
    --card-border: rgba(255, 255, 255, 0.05);
    
    --primary: #8a2be2;
    --primary-glow: rgba(138, 43, 226, 0.4);
    --secondary: #00ffff;
    --secondary-glow: rgba(0, 255, 255, 0.3);
    
    --text-main: #f0f0f5;
    --text-muted: #8c8c9e;
    
    --green: #00e676;
    --red: #ff1744;
    --blue: #2979ff;
}

body {
    font-family: 'Outfit', sans-serif;
    background-color: var(--bg-dark);
    color: var(--text-main);
    overflow: hidden;
    height: 100vh;
}

.glow-bg {
    position: absolute;
    top: -10%;
    left: 20%;
    width: 60%;
    height: 60%;
    background: radial-gradient(circle, var(--primary-glow) 0%, transparent 70%);
    z-index: -1;
    pointer-events: none;
    filter: blur(80px);
}

.app-container {
    display: flex;
    height: 100vh;
    width: 100vw;
    backdrop-filter: blur(10px);
}

/* Sidebar Styling */
.sidebar {
    width: 280px;
    background: var(--sidebar-bg);
    border-right: 1px solid var(--card-border);
    display: flex;
    flex-direction: column;
    padding: 24px;
    justify-content: space-between;
}

.logo {
    display: flex;
    flex-direction: column;
    align-items: center;
    padding-bottom: 24px;
    border-bottom: 1px solid var(--card-border);
    margin-bottom: 30px;
}

.logo .icon {
    font-size: 2.5rem;
    margin-bottom: 10px;
}

.logo h1 {
    font-size: 1.5rem;
    font-weight: 800;
    letter-spacing: 1px;
    background: linear-gradient(45deg, #fff, var(--secondary));
    -webkit-background-clip: text;
    -webkit-text-fill-color: transparent;
}

.logo .badge {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.7rem;
    background: var(--primary);
    padding: 2px 8px;
    border-radius: 10px;
    margin-top: 6px;
}

.nav-menu {
    display: flex;
    flex-direction: column;
    gap: 12px;
    flex-grow: 1;
}

.nav-btn {
    background: transparent;
    border: 1px solid transparent;
    color: var(--text-muted);
    padding: 14px 18px;
    border-radius: 8px;
    text-align: left;
    font-size: 1rem;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.3s ease;
}

.nav-btn:hover {
    background: rgba(255, 255, 255, 0.03);
    color: var(--text-main);
}

.nav-btn.active {
    background: linear-gradient(135deg, var(--primary), rgba(138, 43, 226, 0.5));
    border-color: rgba(138, 43, 226, 0.8);
    color: white;
    box-shadow: 0 4px 15px var(--primary-glow);
}

.sidebar-footer {
    border-top: 1px solid var(--card-border);
    padding-top: 16px;
    font-size: 0.8rem;
    color: var(--text-muted);
}

.sidebar-footer .status-online {
    color: var(--green);
    font-weight: bold;
}

.sidebar-footer .tech {
    font-family: 'JetBrains Mono', monospace;
    margin-top: 4px;
}

/* Workspace Layout */
.workspace {
    flex-grow: 1;
    background: var(--workspace-bg);
    display: flex;
    flex-direction: column;
    overflow-y: auto;
    padding: 30px;
}

.top-bar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    border-bottom: 1px solid var(--card-border);
    padding-bottom: 20px;
    margin-bottom: 30px;
}

.top-bar h2 {
    font-size: 1.8rem;
    font-weight: 800;
}

.top-bar p {
    color: var(--text-muted);
    font-size: 0.9rem;
    margin-top: 4px;
}

.file-actions {
    display: flex;
    gap: 15px;
}

.upload-btn, .download-btn, .add-rule-btn {
    padding: 12px 24px;
    border-radius: 8px;
    font-size: 0.95rem;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.3s ease;
    border: none;
}

.upload-btn {
    background: var(--text-main);
    color: var(--bg-dark);
}

.upload-btn:hover {
    background: white;
    transform: translateY(-2px);
}

.download-btn {
    background: transparent;
    border: 1px solid var(--secondary);
    color: var(--secondary);
}

.download-btn:hover:not(:disabled) {
    background: var(--secondary);
    color: var(--bg-dark);
    box-shadow: 0 0 15px var(--secondary-glow);
    transform: translateY(-2px);
}

.download-btn:disabled {
    opacity: 0.3;
    cursor: not-allowed;
}

/* Panels */
.view-panel {
    display: none;
    flex-direction: column;
    gap: 30px;
    animation: fadeIn 0.4s ease;
}

.view-panel.active {
    display: flex;
}

@keyframes fadeIn {
    from { opacity: 0; transform: translateY(10px); }
    to { opacity: 1; transform: translateY(0); }
}

/* Stat Cards */
.stat-cards-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 20px;
}

.stat-card {
    background: var(--card-bg);
    border: 1px solid var(--card-border);
    padding: 24px;
    border-radius: 12px;
    position: relative;
    overflow: hidden;
}

.stat-card h3 {
    font-size: 0.9rem;
    text-transform: uppercase;
    letter-spacing: 1px;
    color: var(--text-muted);
}

.stat-card .value {
    font-size: 2.2rem;
    font-weight: 800;
    margin: 10px 0 5px;
    font-family: 'JetBrains Mono', monospace;
}

.stat-card .value.green { color: var(--green); }
.stat-card .value.red { color: var(--red); }
.stat-card .value.blue { color: var(--secondary); }

.stat-card .sub-label {
    font-size: 0.8rem;
    color: var(--text-muted);
}

/* Charts */
.charts-section {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 30px;
}

.chart-card, .recent-alerts-card, .table-card, .rules-list-card, .rules-creator {
    background: var(--card-bg);
    border: 1px solid var(--card-border);
    border-radius: 12px;
    padding: 24px;
}

.chart-card h3, .recent-alerts-card h3, .table-card h3, .rules-list-card h3, .rules-creator h3 {
    font-size: 1.1rem;
    margin-bottom: 20px;
    border-left: 3px solid var(--primary);
    padding-left: 10px;
}

.chart-container {
    height: 250px;
    display: flex;
    align-items: center;
    justify-content: center;
}

.placeholder-text {
    color: var(--text-muted);
    font-style: italic;
    font-size: 0.95rem;
}

/* Custom CSS Charts & Lists */
.bar-chart {
    width: 100%;
    height: 100%;
    display: flex;
    flex-direction: column;
    justify-content: center;
    gap: 15px;
}

.chart-row {
    display: flex;
    align-items: center;
    gap: 15px;
    width: 100%;
}

.chart-label {
    width: 70px;
    font-weight: 600;
    font-size: 0.85rem;
}

.chart-track {
    flex-grow: 1;
    height: 14px;
    background: rgba(255, 255, 255, 0.05);
    border-radius: 7px;
    overflow: hidden;
}

.chart-fill {
    height: 100%;
    background: linear-gradient(90deg, var(--primary), var(--secondary));
    border-radius: 7px;
    transition: width 0.8s ease;
}

.chart-pct {
    width: 50px;
    text-align: right;
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.85rem;
}

.app-list {
    width: 100%;
    height: 100%;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 10px;
}

.app-item {
    display: flex;
    justify-content: space-between;
    padding: 12px 16px;
    background: rgba(255, 255, 255, 0.02);
    border-radius: 8px;
    align-items: center;
    border: 1px solid rgba(255, 255, 255, 0.02);
}

.app-item .app-name {
    font-weight: bold;
}

.app-item .app-count {
    font-family: 'JetBrains Mono', monospace;
    background: rgba(255, 255, 255, 0.05);
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 0.85rem;
}

/* Alerts block log */
.blocked-logs-container {
    max-height: 200px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 10px;
}

.blocked-log-item {
    display: flex;
    justify-content: space-between;
    padding: 10px 15px;
    background: rgba(255, 23, 68, 0.05);
    border-left: 3px solid var(--red);
    border-radius: 0 6px 6px 0;
    font-size: 0.9rem;
    align-items: center;
}

.blocked-log-item .details {
    font-family: 'JetBrains Mono', monospace;
}

.blocked-log-item .app-badge {
    background: var(--red);
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 0.75rem;
    font-weight: bold;
    color: white;
}

/* Rules Section */
.rules-workspace {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 30px;
}

.rule-form {
    display: flex;
    flex-direction: column;
    gap: 20px;
}

.form-group {
    display: flex;
    flex-direction: column;
    gap: 8px;
}

.form-group label {
    font-size: 0.85rem;
    text-transform: uppercase;
    letter-spacing: 0.5px;
    color: var(--text-muted);
}

.form-group select, .form-group input {
    background: rgba(0, 0, 0, 0.2);
    border: 1px solid var(--card-border);
    padding: 12px;
    border-radius: 6px;
    color: var(--text-main);
    font-size: 0.95rem;
}

.form-group select:focus, .form-group input:focus {
    border-color: var(--primary);
    outline: none;
}

.form-group small {
    color: var(--text-muted);
    font-size: 0.75rem;
}

.add-rule-btn {
    background: var(--primary);
    color: white;
    margin-top: 10px;
}

.add-rule-btn:hover {
    background: #9b42f5;
    box-shadow: 0 0 15px var(--primary-glow);
    transform: translateY(-2px);
}

.rules-list {
    display: flex;
    flex-direction: column;
    gap: 12px;
    max-height: 400px;
    overflow-y: auto;
}

.rule-item {
    display: flex;
    justify-content: space-between;
    padding: 12px 18px;
    background: rgba(255, 255, 255, 0.02);
    border: 1px solid var(--card-border);
    border-radius: 8px;
    align-items: center;
}

.rule-item-details {
    display: flex;
    align-items: center;
    gap: 10px;
}

.rule-item-details .badge {
    font-size: 0.7rem;
    padding: 2px 8px;
    border-radius: 10px;
    font-weight: bold;
    text-transform: uppercase;
}

.badge.badge-ip { background: var(--blue); }
.badge.badge-domain { background: var(--primary); }
.badge.badge-app { background: var(--secondary); color: var(--bg-dark); }

.rule-item-details .value {
    font-family: 'JetBrains Mono', monospace;
    font-size: 0.95rem;
}

.delete-rule-btn {
    background: transparent;
    border: none;
    color: var(--red);
    cursor: pointer;
    font-size: 1.1rem;
    opacity: 0.7;
    transition: opacity 0.2s;
}

.delete-rule-btn:hover {
    opacity: 1;
}

/* Flows Section */
.flows-controls {
    display: flex;
    justify-content: space-between;
    gap: 20px;
    margin-bottom: 20px;
}

.flows-controls input {
    flex-grow: 1;
    background: var(--card-bg);
    border: 1px solid var(--card-border);
    padding: 12px;
    border-radius: 8px;
    color: var(--text-main);
    font-size: 0.95rem;
}

.flows-controls select {
    background: var(--card-bg);
    border: 1px solid var(--card-border);
    padding: 12px 20px;
    border-radius: 8px;
    color: var(--text-main);
}

.table-card {
    padding: 0;
    overflow-x: auto;
}

.flow-table {
    width: 100%;
    border-collapse: collapse;
    text-align: left;
}

.flow-table th {
    padding: 16px 24px;
    border-bottom: 1px solid var(--card-border);
    color: var(--text-muted);
    font-size: 0.85rem;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}

.flow-table td {
    padding: 16px 24px;
    border-bottom: 1px solid rgba(255, 255, 255, 0.02);
    font-size: 0.9rem;
}

.flow-table tbody tr:hover {
    background: rgba(255, 255, 255, 0.01);
}

.placeholder-cell {
    text-align: center;
    color: var(--text-muted);
    font-style: italic;
    padding: 50px !important;
}

.ip-col {
    font-family: 'JetBrains Mono', monospace;
    font-weight: 600;
}

.proto-badge {
    background: rgba(255, 255, 255, 0.05);
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 0.75rem;
    font-family: 'JetBrains Mono', monospace;
}

.action-allowed {
    color: var(--green);
    font-weight: bold;
}

.action-blocked {
    color: var(--red);
    font-weight: bold;
}

/* Loader Overlay */
.loader-overlay {
    position: fixed;
    top: 0;
    left: 0;
    width: 100vw;
    height: 100vh;
    background: rgba(10, 11, 16, 0.9);
    z-index: 9999;
    display: none;
    flex-direction: column;
    justify-content: center;
    align-items: center;
    gap: 20px;
    backdrop-filter: blur(5px);
}

.loader-overlay.active {
    display: flex;
}

.spinner {
    width: 50px;
    height: 50px;
    border: 3px solid rgba(255, 255, 255, 0.05);
    border-top: 3px solid var(--primary);
    border-radius: 50%;
    animation: spin 1s linear infinite;
}

@keyframes spin {
    0% { transform: rotate(0deg); }
    100% { transform: rotate(360deg); }
}
"""

JS_APP = """// Active Security Rules List
let rules = [
    { type: 'app', value: 'YouTube' },
    { type: 'app', value: 'Facebook' },
    { type: 'domain', value: 'tiktok.com' },
    { type: 'ip', value: '192.168.1.50' }
];

// Currently loaded pcap statistics
let currentStats = null;

document.addEventListener('DOMContentLoaded', () => {
    initNavigation();
    initRules();
    initUpload();
    initDownload();
    renderRules();
});

// 1. Navigation Controller
function initNavigation() {
    const navButtons = document.querySelectorAll('.nav-btn');
    const panels = document.querySelectorAll('.view-panel');
    
    navButtons.forEach(btn => {
        btn.addEventListener('click', () => {
            navButtons.forEach(b => b.classList.remove('active'));
            panels.forEach(p => p.classList.remove('active'));
            
            btn.classList.add('active');
            const targetId = btn.dataset.target;
            document.getElementById(targetId).classList.add('active');
            
            // Update Page Titles
            const titleMap = {
                'dashboard-view': ['System Dashboard', 'Monitor deep packet inspection statistics and analytics.'],
                'rules-view': ['Filtering Rules Console', 'Deploy rules to block specific IPs, domains, or applications.'],
                'flows-view': ['Connection Tracker Table', 'Search and inspect raw network flows parsed by the engine.']
            };
            
            document.getElementById('current-view-title').innerText = titleMap[targetId][0];
            document.getElementById('current-view-desc').innerText = titleMap[targetId][1];
        });
    });
}

// 2. Rules Manager
function initRules() {
    const form = document.getElementById('rule-form');
    form.addEventListener('submit', (e) => {
        e.preventDefault();
        const type = document.getElementById('rule-type').value;
        const value = document.getElementById('rule-value').value.trim();
        
        if (value) {
            // Check if rule already exists
            const exists = rules.some(r => r.type === type && r.value.toLowerCase() === value.toLowerCase());
            if (!exists) {
                rules.push({ type, value });
                renderRules();
                // If a PCAP is already analyzed, we submit rules and ask server to re-evaluate (upload logic)
                if (currentStats) {
                    processPcap(currentPcapBytes);
                }
            }
            form.reset();
        }
    });
}

function deleteRule(index) {
    rules.splice(index, 1);
    renderRules();
    if (currentStats) {
        processPcap(currentPcapBytes);
    }
}

function renderRules() {
    const container = document.getElementById('active-rules-list');
    container.innerHTML = '';
    
    if (rules.length === 0) {
        container.innerHTML = '<p class="placeholder-text">No filtering rules configured.</p>';
        return;
    }
    
    rules.forEach((rule, idx) => {
        const item = document.createElement('div');
        item.className = 'rule-item';
        
        let label = 'IP';
        if (rule.type === 'domain') label = 'DNS/SNI';
        if (rule.type === 'app') label = 'APP';
        
        item.innerHTML = `
            <div class="rule-item-details">
                <span class="badge badge-${rule.type}">${label}</span>
                <span class="value">${escapeHtml(rule.value)}</span>
            </div>
            <button class="delete-rule-btn" onclick="deleteRule(${idx})">🗑️</button>
        `;
        container.appendChild(item);
    });
}

// 3. Upload & Processing Engine
let currentPcapBytes = null;

function initUpload() {
    const fileInput = document.getElementById('pcap-upload');
    fileInput.addEventListener('change', (e) => {
        const file = e.target.files[0];
        if (file) {
            const reader = new FileReader();
            showLoader(true);
            
            reader.onload = function(evt) {
                currentPcapBytes = evt.target.result;
                processPcap(currentPcapBytes);
            };
            
            reader.readAsArrayBuffer(file);
        }
    });
}

function processPcap(arrayBuffer) {
    showLoader(true);
    
    // We send rules and pcap to API
    // Since we want zero-dependencies, we send rules in a custom header
    // and raw binary in request body.
    fetch('/api/process', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/octet-stream',
            'X-AetherGuard-Rules': JSON.stringify(rules)
        },
        body: arrayBuffer
    })
    .then(response => {
        if (!response.ok) throw new Error('API processing error');
        return response.json();
    })
    .then(data => {
        currentStats = data;
        renderDashboard(data);
        renderFlows(data);
        document.getElementById('btn-download').removeAttribute('disabled');
        showLoader(false);
    })
    .catch(err => {
        console.error(err);
        showLoader(false);
        alert('Failed to inspect PCAP file. Ensure it is a valid format.');
    });
}

// 4. Download Result
function initDownload() {
    const btn = document.getElementById('btn-download');
    btn.addEventListener('click', () => {
        if (!currentStats) return;
        
        // Trigger file download from `/api/download`
        window.location.href = '/api/download';
    });
}

// 5. Visualizer Renderers
function renderDashboard(data) {
    // Stat Cards
    document.getElementById('val-total-packets').innerText = data.stats.packets_total.toLocaleString();
    document.getElementById('val-forwarded-packets').innerText = data.stats.packets_forwarded.toLocaleString();
    document.getElementById('val-blocked-packets').innerText = data.stats.packets_dropped.toLocaleString();
    document.getElementById('val-active-flows').innerText = data.flows.length.toLocaleString();
    
    const forwardPct = data.stats.packets_total > 0 ? (data.stats.packets_forwarded / data.stats.packets_total * 100).toFixed(1) : 0;
    const dropPct = data.stats.packets_total > 0 ? (data.stats.packets_dropped / data.stats.packets_total * 100).toFixed(1) : 0;
    
    document.getElementById('val-forwarded-pct').innerText = `${forwardPct}% of traffic`;
    document.getElementById('val-blocked-pct').innerText = `${dropPct}% drop rate`;
    
    // Protocol Chart Ratios
    const chart = document.getElementById('proto-chart');
    chart.innerHTML = '';
    
    const protos = ['HTTPS', 'HTTP', 'DNS', 'TCP', 'UDP', 'OTHER'];
    const total = data.stats.packets_total || 1;
    
    protos.forEach(proto => {
        const count = data.protocols[proto] || 0;
        if (count > 0) {
            const pct = (count / total * 100).toFixed(1);
            const row = document.createElement('div');
            row.className = 'chart-row';
            row.innerHTML = `
                <span class="chart-label">${proto}</span>
                <div class="chart-track">
                    <div class="chart-fill" style="width: ${pct}%"></div>
                </div>
                <span class="chart-pct">${pct}%</span>
            `;
            chart.appendChild(row);
        }
    });
    
    if (chart.innerHTML === '') {
        chart.innerHTML = '<p class="placeholder-text">No traffic matched standard protocols.</p>';
    }
    
    // Top Apps List
    const appContainer = document.getElementById('app-list-container');
    appContainer.innerHTML = '';
    
    const sortedApps = Object.entries(data.apps).sort((a, b) => b[1] - a[1]);
    if (sortedApps.length === 0) {
        appContainer.innerHTML = '<p class="placeholder-text">No application signatures matched.</p>';
    } else {
        sortedApps.forEach(([app, count]) => {
            const item = document.createElement('div');
            item.className = 'app-item';
            item.innerHTML = `
                <span class="app-name">${escapeHtml(app)}</span>
                <span class="app-count">${count.toLocaleString()} pkts</span>
            `;
            appContainer.appendChild(item);
        });
    }
    
    // Blocked logs
    const logsContainer = document.getElementById('blocked-logs');
    logsContainer.innerHTML = '';
    
    const blockedFlows = data.flows.filter(f => f.blocked);
    if (blockedFlows.length === 0) {
        logsContainer.innerHTML = '<p class="placeholder-text">No packets blocked. System secure.</p>';
    } else {
        // Show top 5 blocked flows
        blockedFlows.slice(0, 8).forEach(flow => {
            const item = document.createElement('div');
            item.className = 'blocked-log-item';
            item.innerHTML = `
                <span class="details">${escapeHtml(flow.src)} ➔ ${escapeHtml(flow.dst)} (${escapeHtml(flow.protocol)})</span>
                <span class="app-badge">${escapeHtml(flow.app !== 'UNKNOWN' ? flow.app : (flow.domain || 'Rule Block'))}</span>
            `;
            logsContainer.appendChild(item);
        });
    }
}

// 6. Flows Table Renderer
function renderFlows(data) {
    const tbody = document.getElementById('flow-table-body');
    tbody.innerHTML = '';
    
    if (!data.flows || data.flows.length === 0) {
        tbody.innerHTML = '<tr><td colspan="7" class="placeholder-cell">No active connection flows tracked.</td></tr>';
        return;
    }
    
    // Bind search and filter events
    const searchInput = document.getElementById('flow-search');
    const filterSelect = document.getElementById('flow-filter');
    
    const filterFlows = () => {
        const query = searchInput.value.toLowerCase().trim();
        const actionFilter = filterSelect.value;
        
        tbody.innerHTML = '';
        let matchCount = 0;
        
        data.flows.forEach(flow => {
            // Apply Search filter
            const matchesSearch = flow.src.toLowerCase().includes(query) ||
                                  flow.dst.toLowerCase().includes(query) ||
                                  flow.protocol.toLowerCase().includes(query) ||
                                  flow.domain.toLowerCase().includes(query) ||
                                  flow.app.toLowerCase().includes(query);
                                  
            // Apply Actions drop-down filter
            let matchesAction = true;
            if (actionFilter === 'blocked') matchesAction = flow.blocked;
            if (actionFilter === 'allowed') matchesAction = !flow.blocked;
            
            if (matchesSearch && matchesAction) {
                matchCount++;
                const tr = document.createElement('tr');
                tr.innerHTML = `
                    <td class="ip-col">${escapeHtml(flow.src)}</td>
                    <td class="ip-col">${escapeHtml(flow.dst)}</td>
                    <td><span class="proto-badge">${escapeHtml(flow.protocol)}</span></td>
                    <td class="domain-col">${escapeHtml(flow.domain || '-')}</td>
                    <td><strong>${escapeHtml(flow.app)}</strong></td>
                    <td class="vol-col">${flow.packets} pkts / ${formatBytes(flow.bytes)}</td>
                    <td class="${flow.blocked ? 'action-blocked' : 'action-allowed'}">
                        ${flow.blocked ? '❌ BLOCKED' : '🟢 ALLOWED'}
                    </td>
                `;
                tbody.appendChild(tr);
            }
        });
        
        if (matchCount === 0) {
            tbody.innerHTML = '<tr><td colspan="7" class="placeholder-cell">No matching connection flows found.</td></tr>';
        }
    };
    
    searchInput.oninput = filterFlows;
    filterSelect.onchange = filterFlows;
    
    // First render
    filterFlows();
}

// 7. Helpers
function formatBytes(bytes) {
    if (bytes === 0) return '0 B';
    const k = 1024;
    const sizes = ['B', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

function escapeHtml(str) {
    if (!str) return '';
    return str.replace(/&/g, '&amp;')
              .replace(/</g, '&lt;')
              .replace(/>/g, '&gt;')
              .replace(/"/g, '&quot;')
              .replace(/'/g, '&#039;');
}

function showLoader(visible) {
    const loader = document.getElementById('loader');
    if (visible) {
        loader.classList.add('active');
    } else {
        loader.classList.remove('active');
    }
}
"""


# =============================================================================
# Python BaseHTTPRequestHandler API Server Routing
# =============================================================================

class AetherGuardServer(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.0'
    # Class-level state to store the last generated filtered pcap bytes
    last_filtered_pcap = None

    def log_message(self, format, *args):
        # Disable default request logging to avoid console noise unless verbose
        pass

    def do_GET(self):
        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path

        if path in ('/', '/index.html'):
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.end_headers()
            if os.path.exists('index.html'):
                with open('index.html', 'rb') as f:
                    self.wfile.write(f.read())
            else:
                self.wfile.write(HTML_INDEX.encode('utf-8'))
            
        elif path == '/index.css':
            self.send_response(200)
            self.send_header('Content-Type', 'text/css; charset=utf-8')
            self.end_headers()
            if os.path.exists('index.css'):
                with open('index.css', 'rb') as f:
                    self.wfile.write(f.read())
            else:
                self.wfile.write(CSS_INDEX.encode('utf-8'))
            
        elif path == '/app.js':
            self.send_response(200)
            self.send_header('Content-Type', 'application/javascript; charset=utf-8')
            self.end_headers()
            if os.path.exists('app.js'):
                with open('app.js', 'rb') as f:
                    self.wfile.write(f.read())
            else:
                self.wfile.write(JS_APP.encode('utf-8'))
            
        elif path == '/api/download':
            if AetherGuardServer.last_filtered_pcap:
                self.send_response(200)
                self.send_header('Content-Type', 'application/octet-stream')
                self.send_header('Content-Disposition', 'attachment; filename="aetherguard_filtered.pcap"')
                self.end_headers()
                self.wfile.write(AetherGuardServer.last_filtered_pcap)
            else:
                self.send_error(404, "No filtered PCAP data available. Run analysis first.")
                
        else:
            self.send_error(404, "File not found.")

    def do_POST(self):
        parsed_url = urllib.parse.urlparse(self.path)
        path = parsed_url.path

        if path == '/api/process':
            # 1. Read input rules
            rules_header = self.headers.get('X-AetherGuard-Rules', '[]')
            try:
                rules_json = json.loads(rules_header)
            except Exception:
                rules_json = []

            # Initialize filtering rules
            rules = FilteringRules()
            for r in rules_json:
                rtype = r.get('type')
                rval = r.get('value')
                if rtype == 'ip':
                    rules.add_ip(rval)
                elif rtype == 'domain':
                    rules.add_domain(rval)
                elif rtype == 'app':
                    rules.add_app(rval)

            # 2. Read PCAP bytes from POST body
            content_length = int(self.headers.get('Content-Length', 0))
            if content_length <= 0:
                self.send_error(400, "Missing PCAP data.")
                return

            pcap_bytes = self.rfile.read(content_length)

            try:
                # 3. Analyze and Filter PCAP
                engine = AetherGuardEngine(rules)
                output_io = BytesIO()
                stats_report = engine.process_pcap(pcap_bytes, output_io)
                
                # Save processed pcap bytes
                AetherGuardServer.last_filtered_pcap = output_io.getvalue()
                
                # 4. Return results as JSON
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(json.dumps(stats_report).encode('utf-8'))
            except Exception as e:
                import traceback
                traceback.print_exc()
                self.send_error(500, f"Error processing PCAP: {str(e)}")
        else:
            self.send_error(404, "Endpoint not found.")


# =============================================================================
# CLI Mode Execution
# =============================================================================

def run_cli(args):
    print("\n=======================================================")
    print("      AetherGuard-DPI Core Network Security Engine")
    print("=======================================================\n")
    
    if not os.path.exists(args.input_pcap):
        print(f"Error: Input PCAP file '{args.input_pcap}' does not exist.")
        sys.exit(1)

    rules = FilteringRules()
    
    # Process CLI command rules
    if args.block_ip:
        for ip in args.block_ip:
            rules.add_ip(ip)
            print(f"[Rules] Blocked IP: {ip}")
            
    if args.block_domain:
        for dom in args.block_domain:
            rules.add_domain(dom)
            print(f"[Rules] Blocked Domain substring: {dom}")
            
    if args.block_app:
        for app in args.block_app:
            rules.add_app(app)
            print(f"[Rules] Blocked App signature: {app}")

    print(f"\n[DPI] Reading file: {args.input_pcap}")
    print(f"[DPI] Writing output: {args.output_pcap}")

    engine = AetherGuardEngine(rules)
    
    try:
        with open(args.output_pcap, 'wb') as out_f:
            report = engine.process_pcap(args.input_pcap, out_f)
            
        print("\n" + "="*55)
        print("                 PROCESSING REPORT")
        print("="*55)
        print(f"Total Packets:      {report['stats']['packets_total']:>12,}")
        print(f"Total Bytes:        {report['stats']['bytes_total']:>12,}")
        print(f"Forwarded Packets:  {report['stats']['packets_forwarded']:>12,}")
        print(f"Dropped/Blocked:    {report['stats']['packets_dropped']:>12,}")
        print(f"Drop Rate:          {report['stats']['drop_rate']:>11.2f}%")
        print("="*55)
        print("               PROTOCOL BREAKDOWN")
        print("="*55)
        for proto, count in report['protocols'].items():
            if count > 0:
                pct = count / report['stats']['packets_total'] * 100
                bar = "#" * int(pct / 5)
                print(f" - {proto:<8} {count:>8,} ({pct:>5.1f}%) {bar}")
        print("="*55)
        
        if report['apps']:
            print("               APPLICATION IDENTITIES")
            print("="*55)
            for app_name, count in sorted(report['apps'].items(), key=lambda x: x[1], reverse=True):
                print(f" - {app_name:<12} {count:>8,} pkts")
            print("="*55)
            
        # Write analytics report if requested
        if args.export_json:
            with open(args.export_json, 'w') as jf:
                json.dump(report, jf, indent=4)
            print(f"Exported JSON report to: {args.export_json}")
            
        if args.export_markdown:
            with open(args.export_markdown, 'w') as mf:
                mf.write(generate_markdown_report(report))
            print(f"Exported Markdown report to: {args.export_markdown}")
            
    except Exception as e:
        print(f"\nFailed to process PCAP file: {e}")
        sys.exit(1)


def generate_markdown_report(report):
    s = report['stats']
    md = []
    md.append("# AetherGuard-DPI Security Traffic Analysis")
    md.append("\\n## Traffic Execution Summary\\n")
    md.append("| Metric | Value |")
    md.append("| --- | --- |")
    md.append(f"| Total Packets | {s['packets_total']:,} |")
    md.append(f"| Total Bytes | {s['bytes_total']:,} |")
    md.append(f"| Forwarded Packets | {s['packets_forwarded']:,} |")
    md.append(f"| Dropped/Blocked Packets | {s['packets_dropped']:,} |")
    md.append(f"| Traffic Drop Rate | {s['drop_rate']:.2f}% |")
    
    md.append("\\n## Protocol Ratios\\n")
    md.append("| Protocol | Packets | Ratio |")
    md.append("| --- | --- | --- |")
    for proto, count in report['protocols'].items():
        if count > 0:
            pct = count / s['packets_total'] * 100
            md.append(f"| {proto} | {count:,} | {pct:.1f}% |")
            
    if report['apps']:
        md.append("\\n## Identified Applications\\n")
        md.append("| Application | Packet Count |")
        md.append("| --- | --- |")
        for app, count in sorted(report['apps'].items(), key=lambda x: x[1], reverse=True):
            md.append(f"| {app} | {count:,} |")
            
    return "\\n".join(md)


# =============================================================================
# Main Orchestrator / Server Launcher
# =============================================================================

def main():
    parser = argparse.ArgumentParser(description="AetherGuard-DPI Network Traffic Inspection Tool.")
    parser.add_argument('input_pcap', nargs='?', help="Input PCAP file to parse")
    parser.add_argument('output_pcap', nargs='?', help="Output PCAP file containing allowed traffic")
    parser.add_argument('--server', action='store_true', help="Start the AetherGuard interactive Web Dashboard")
    parser.add_argument('--port', type=int, default=8000, help="Port to run the HTTP Server on (default: 8000)")
    parser.add_argument('--block-ip', action='append', help="Block source or destination IP address")
    parser.add_argument('--block-domain', action='append', help="Block domain query or SNI server name (substring match)")
    parser.add_argument('--block-app', action='append', help="Block applications by standard signature (e.g. YouTube, Facebook)")
    parser.add_argument('--export-json', help="Export analysis report as a JSON file")
    parser.add_argument('--export-markdown', help="Export analysis report as a Markdown file")

    args = parser.parse_args()

    if args.server or (args.input_pcap is None):
        # Start server mode
        print("\n=======================================================")
        print("      AetherGuard-DPI Core Network Security Server")
        print("=======================================================")
        server_address = ('', args.port)
        httpd = HTTPServer(server_address, AetherGuardServer)
        print(f"\n[HTTP] AetherGuard Web Dashboard listening on: http://localhost:{args.port}")
        print("[HTTP] Drag and drop a PCAP file directly into the browser to analyze!")
        print("[HTTP] Press Ctrl+C to terminate.")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n[HTTP] Server shutting down safely. Goodbye!")
            sys.exit(0)
    else:
        # Run CLI mode
        if not args.output_pcap:
            parser.error("CLI Mode requires BOTH input_pcap and output_pcap arguments.")
        run_cli(args)


if __name__ == '__main__':
    main()
