#!/usr/bin/env python3
"""Deterministic pure-stdlib PCAP generator for remmap-zeek-ai-security tests."""

import os
import socket
import struct

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pcaps")
os.makedirs(OUT_DIR, exist_ok=True)

CLIENT_MAC = b"\x02\x00\x00\x00\x00\x01"
SERVER_MAC = b"\x02\x00\x00\x00\x00\x02"


def ipv4_checksum(header: bytes) -> int:
    if len(header) % 2:
        header += b"\x00"
    total = sum(struct.unpack(f"!{len(header)//2}H", header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ipv4(src: str, dst: str, proto: int, payload: bytes, ip_id: int = 1) -> bytes:
    src_b = socket.inet_aton(src)
    dst_b = socket.inet_aton(dst)
    total_len = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ip_id, 0x4000, 64, proto, 0, src_b, dst_b)
    ck = ipv4_checksum(hdr)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, ip_id, 0x4000, 64, proto, ck, src_b, dst_b)
    return hdr + payload


def build_eth(src_mac: bytes, dst_mac: bytes, ip_pkt: bytes) -> bytes:
    return dst_mac + src_mac + struct.pack("!H", 0x0800) + ip_pkt


def build_tcp_segment(sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, 0, 0) + payload


def build_udp_datagram(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


class PcapWriter:
    def __init__(self, path: str):
        self.path = path
        self.packets = []
        self.ts = 1766700000
        self.usec = 0
        self.ip_id = 1

    def add(self, frame: bytes, delta_us: int = 1000):
        self.usec += delta_us
        while self.usec >= 1_000_000:
            self.ts += 1
            self.usec -= 1_000_000
        self.packets.append((self.ts, self.usec, frame))

    def add_tcp_flow(self, src: str, sport: int, dst: str, dport: int,
                     client_payload: bytes = b"", server_payload: bytes = b""):
        c_seq = 1000
        s_seq = 5000
        self._tcp(src, dst, CLIENT_MAC, SERVER_MAC, sport, dport, c_seq, 0, 0x02)
        c_seq += 1
        self._tcp(dst, src, SERVER_MAC, CLIENT_MAC, dport, sport, s_seq, c_seq, 0x12)
        s_seq += 1
        self._tcp(src, dst, CLIENT_MAC, SERVER_MAC, sport, dport, c_seq, s_seq, 0x10)
        if client_payload:
            self._tcp(src, dst, CLIENT_MAC, SERVER_MAC, sport, dport, c_seq, s_seq, 0x18, client_payload)
            c_seq += len(client_payload)
            self._tcp(dst, src, SERVER_MAC, CLIENT_MAC, dport, sport, s_seq, c_seq, 0x10)
        if server_payload:
            self._tcp(dst, src, SERVER_MAC, CLIENT_MAC, dport, sport, s_seq, c_seq, 0x18, server_payload)
            s_seq += len(server_payload)
            self._tcp(src, dst, CLIENT_MAC, SERVER_MAC, sport, dport, c_seq, s_seq, 0x10)
        self._tcp(src, dst, CLIENT_MAC, SERVER_MAC, sport, dport, c_seq, s_seq, 0x11)
        c_seq += 1
        self._tcp(dst, src, SERVER_MAC, CLIENT_MAC, dport, sport, s_seq, c_seq, 0x11)
        s_seq += 1
        self._tcp(src, dst, CLIENT_MAC, SERVER_MAC, sport, dport, c_seq, s_seq, 0x10)

    def _tcp(self, src, dst, smac, dmac, sport, dport, seq, ack, flags, payload=b""):
        seg = build_tcp_segment(sport, dport, seq, ack, flags, payload)
        ip = build_ipv4(src, dst, 6, seg, self.ip_id)
        self.ip_id = (self.ip_id + 1) & 0xFFFF
        self.add(build_eth(smac, dmac, ip))

    def add_udp(self, src: str, sport: int, dst: str, dport: int, payload: bytes):
        dgram = build_udp_datagram(sport, dport, payload)
        ip = build_ipv4(src, dst, 17, dgram, self.ip_id)
        self.ip_id = (self.ip_id + 1) & 0xFFFF
        self.add(build_eth(CLIENT_MAC, SERVER_MAC, ip))

    def write(self):
        with open(self.path, "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
            for ts, usec, frame in self.packets:
                f.write(struct.pack("<IIII", ts, usec, len(frame), len(frame)))
                f.write(frame)


def build_tls_client_hello(sni: str) -> bytes:
    host_b = sni.encode("ascii")
    sni_entry = struct.pack("!BH", 0, len(host_b)) + host_b
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack("!H", len(sni_ext)) + sni_ext

    body = (
        b"\x03\x03"
        + b"\x11" * 32
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + extensions
    )
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def build_dns_query(domain: str, qtype: int = 1, txid: int = 0x1234) -> bytes:
    hdr = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".")) + b"\x00"
    return hdr + qname + struct.pack("!HH", qtype, 1)


def build_snmp_v2c_get(community: str = "public") -> bytes:
    oid = b"\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00"
    varbind = b"\x30" + bytes([len(oid) + 2]) + oid + b"\x05\x00"
    vblist = b"\x30" + bytes([len(varbind)]) + varbind
    pdu_body = b"\x02\x01\x01\x02\x01\x00\x02\x01\x00" + vblist
    pdu = b"\xa0" + bytes([len(pdu_body)]) + pdu_body
    comm = community.encode("ascii")
    msg_body = b"\x02\x01\x01\x04" + bytes([len(comm)]) + comm + pdu
    return b"\x30" + bytes([len(msg_body)]) + msg_body


def gen_mcp_a2a():
    w = PcapWriter(os.path.join(OUT_DIR, "mcp_a2a.pcap"))
    mcp_body = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"scan"}}'
    mcp_req = (
        b"POST /mcp HTTP/1.1\r\n"
        b"Host: mcp.untrusted-agent.example\r\n"
        b"Content-Type: application/json\r\n"
        b"MCP-Protocol-Version: 2025-03-26\r\n"
        b"Mcp-Session-Id: sess-demo-01\r\n"
        + f"Content-Length: {len(mcp_body)}\r\n\r\n".encode()
        + mcp_body
    )
    ok_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"
    w.add_tcp_flow("10.10.1.5", 51001, "93.184.216.20", 80, mcp_req, ok_resp)

    a2a_card_req = (
        b"GET /.well-known/agent.json HTTP/1.1\r\n"
        b"Host: agent.external-peer.example\r\n"
        b"Accept: application/json\r\n\r\n"
    )
    w.add_tcp_flow("10.10.1.5", 51002, "93.184.216.21", 80, a2a_card_req, ok_resp)

    a2a_task_body = b'{"jsonrpc":"2.0","id":2,"method":"tasks/send","params":{"id":"t1"}}'
    a2a_task_req = (
        b"POST /a2a HTTP/1.1\r\n"
        b"Host: agent.external-peer.example\r\n"
        b"Content-Type: application/json\r\n"
        + f"Content-Length: {len(a2a_task_body)}\r\n\r\n".encode()
        + a2a_task_body
    )
    w.add_tcp_flow("10.10.1.5", 51003, "93.184.216.21", 80, a2a_task_req, ok_resp)
    w.write()


def gen_llm_egress():
    w = PcapWriter(os.path.join(OUT_DIR, "llm_egress.pcap"))
    w.add_tcp_flow("10.10.2.10", 52001, "198.51.100.30", 443, build_tls_client_hello("api.openai.com"))
    w.add_tcp_flow("10.10.2.10", 52002, "198.51.100.31", 443, build_tls_client_hello("api.anthropic.com"))
    w.write()


def gen_dns_exfil():
    w = PcapWriter(os.path.join(OUT_DIR, "dns_exfil.pcap"))
    exfil_label = "a9f3k2m8p4q7r1t6v9w2x5y8z3b6c4d7e1g5h9j2l4n6s8u0k3m7"
    w.add_udp("10.10.3.15", 53001, "10.10.3.1", 53, build_dns_query(f"{exfil_label}.exfil-test.example", 1, 0x1001))
    w.add_udp("10.10.3.15", 53002, "10.10.3.1", 53, build_dns_query("www.example.com", 1, 0x1002))
    for i in range(22):
        w.add_udp("10.10.3.16", 53100 + i, "10.10.3.1", 53, build_dns_query(f"chunk{i}.tunnel-test.example", 16, 0x2000 + i))
    w.add_tcp_flow("10.10.3.17", 53200, "1.1.1.1", 443, build_tls_client_hello("cloudflare-dns.com"))
    w.write()


def gen_net_infra():
    w = PcapWriter(os.path.join(OUT_DIR, "net_infra.pcap"))
    w.add_tcp_flow("10.10.4.5", 54001, "10.10.4.254", 23, b"\xff\xfd\x18")
    w.add_tcp_flow("10.10.4.99", 54002, "10.10.4.1", 179)
    w.add_udp("10.10.4.5", 54003, "10.10.4.254", 161, build_snmp_v2c_get("secret-community-string"))
    w.write()


def gen_cloud_imds():
    w = PcapWriter(os.path.join(OUT_DIR, "cloud_imds.pcap"))
    ok_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nrole"
    imdsv1_req = (
        b"GET /latest/meta-data/iam/security-credentials/prod-role HTTP/1.1\r\n"
        b"Host: 169.254.169.254\r\n\r\n"
    )
    w.add_tcp_flow("10.10.5.10", 55001, "169.254.169.254", 80, imdsv1_req, ok_resp)

    imdsv2_req = (
        b"GET /latest/meta-data/iam/security-credentials/prod-role HTTP/1.1\r\n"
        b"Host: 169.254.169.254\r\n"
        b"X-aws-ec2-metadata-token: valid-session-token-v2\r\n\r\n"
    )
    w.add_tcp_flow("10.10.5.11", 55002, "169.254.169.254", 80, imdsv2_req, ok_resp)

    cred_req = (
        b"GET /v1/status HTTP/1.1\r\n"
        b"Host: internal-api.example\r\n"
        b"Authorization: Bearer sk-proj-TestFakeSecretKeyValue1234567890ABCD\r\n\r\n"
    )
    w.add_tcp_flow("10.10.5.12", 55003, "198.51.100.50", 80, cred_req, ok_resp)
    w.write()


def gen_benign():
    w = PcapWriter(os.path.join(OUT_DIR, "benign.pcap"))
    req = b"GET /docs/index.html HTTP/1.1\r\nHost: docs.example.org\r\n\r\n"
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    w.add_tcp_flow("10.10.9.5", 59001, "198.51.100.90", 80, req, resp)
    w.add_tcp_flow("10.10.9.5", 59002, "198.51.100.91", 443, build_tls_client_hello("www.example.org"))
    w.add_udp("10.10.9.5", 59003, "10.10.9.1", 53, build_dns_query("www.example.org", 1, 0x9001))
    w.write()




def gen_aof_behavioral():
    w = PcapWriter(os.path.join(OUT_DIR, "aof_behavioral.pcap"))
    ok_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

    # Positive 1: 10.10.6.10 rapid burst across 4 distinct UA tool families (16 reqs < 60s)
    uas = [
        b"curl/8.5.0",
        b"python-requests/2.32.3",
        b"Go-http-client/1.1",
        b"Mozilla/5.0 (X11; Linux x86_64) Firefox/131.0",
    ]
    for i in range(16):
        ua = uas[i % len(uas)]
        req = (
            f"GET /probe/{i} HTTP/1.1\r\n".encode()
            + b"Host: target.internal.example\r\n"
            + b"User-Agent: " + ua + b"\r\n\r\n"
        )
        w.add_tcp_flow("10.10.6.10", 56000 + i, "10.10.6.100", 80, req, ok_resp)

    # Positive 2: AI-platform exploitation probes (Ray /api/jobs, Langflow /api/v1/validate/code)
    ray_req = (
        b"POST /api/jobs/ HTTP/1.1\r\n"
        b"Host: ray-head.internal.example:8265\r\n"
        b"User-Agent: python-httpx/0.27.2\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 2\r\n\r\n{}"
    )
    w.add_tcp_flow("10.10.6.20", 56100, "10.10.6.101", 8265, ray_req, ok_resp)

    langflow_req = (
        b"POST /api/v1/validate/code HTTP/1.1\r\n"
        b"Host: langflow.internal.example:7860\r\n"
        b"User-Agent: curl/8.5.0\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 2\r\n\r\n{}"
    )
    w.add_tcp_flow("10.10.6.20", 56101, "10.10.6.102", 7860, langflow_req, ok_resp)

    # Positive 3: Explicit AOF framework artifacts (ARTEX_UA header & HexStrike URI)
    artex_req = (
        b"GET /wp-login.php HTTP/1.1\r\n"
        b"Host: cms.internal.example\r\n"
        b"User-Agent: ARTEX_UA/2.1\r\n\r\n"
    )
    w.add_tcp_flow("10.10.6.30", 56200, "10.10.6.103", 80, artex_req, ok_resp)

    hexstrike_req = (
        b"GET /hexstrike/status HTTP/1.1\r\n"
        b"Host: agent-host.internal.example\r\n"
        b"User-Agent: curl/8.5.0\r\n\r\n"
    )
    w.add_tcp_flow("10.10.6.31", 56201, "10.10.6.104", 80, hexstrike_req, ok_resp)

    # Negative 1: 10.10.6.50 sends 16 requests with a SINGLE browser UA family (no alert)
    for i in range(16):
        req = (
            f"GET /assets/img{i}.png HTTP/1.1\r\n".encode()
            + b"Host: web.internal.example\r\n"
            + b"User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15\r\n\r\n"
        )
        w.add_tcp_flow("10.10.6.50", 56300 + i, "10.10.6.105", 80, req, ok_resp)

    # Negative 2: 10.10.6.51 sends only 6 requests across 3 UA families (below 15-req threshold)
    for i in range(6):
        ua = uas[i % 3]
        req = (
            f"GET /health/{i} HTTP/1.1\r\n".encode()
            + b"Host: api.internal.example\r\n"
            + b"User-Agent: " + ua + b"\r\n\r\n"
        )
        w.add_tcp_flow("10.10.6.51", 56400 + i, "10.10.6.106", 80, req, ok_resp)

    w.write()


def gen_aof_artex():
    w = PcapWriter(os.path.join(OUT_DIR, "aof_artex.pcap"))
    ok_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
    positives = ["artex-enrich/1.0", "artex-agent", "artex/1.0", "artx/1.0", "antifox", "scopeweaver", "ARTEX-ENRICH/1.0", "ArTex-Agent", "ANTIFOX/1.0"]
    for i, ua in enumerate(positives):
        req = ("GET / HTTP/1.1\r\nHost: web.example.org\r\nUser-Agent: " + ua + "\r\n\r\n").encode()
        w.add_tcp_flow(f"10.10.7.{10 + i}", 57000 + i, "10.10.7.100", 80, req, ok_resp)

    negatives = [
        b"GET /diy/artex/1.0 HTTP/1.1\r\nHost: artex.example.org\r\nUser-Agent: Mozilla/5.0\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: web.example.org\r\nReferer: https://example.org/artex-enrich/1.0\r\nX-Product: Artex ceiling coating\r\nUser-Agent: curl/8.5.0\r\n\r\n",
        b"GET /products?q=antifox&r=scopeweaver HTTP/1.1\r\nHost: web.example.org\r\nUser-Agent: Artex ceiling coating guide\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: web.example.org\r\nX-Product: artex/1.0\r\nUser-Agent: artx/1x0\r\n\r\n",
    ]
    for i, req in enumerate(negatives):
        w.add_tcp_flow(f"10.10.7.{50 + i}", 57100 + i, "10.10.7.100", 80, req, ok_resp)
    w.write()


AGENT_FINDINGS = [{'id': 'MCP001',
  'event': {'rule_id': 'MCP001',
            'scanner': 'mcp',
            'title': 'Hardcoded Credential or API Token in MCP Config',
            'message': 'An MCP configuration embeds a hardcoded API key, bearer token, or secret in env vars, headers, '
                       'or command arguments (headers, token options, or URL query parameters).',
            'severity': 'critical',
            'target': '.mcp.json',
            'line': 1,
            'evidence': '',
            'remediation': '',
            'cwe': ['CWE-798'],
            'owasp_agentic': ['ASI03'],
            'owasp_mcp': ['MCP01'],
            'mitre_atlas': [],
            'eu_ai_act': ['Art. 14', 'Art. 15'],
            'help_uri': 'https://remmap.com/tools#rule-mcp001',
            'metadata': {}}},
 {'id': 'MCP032',
  'event': {'class_uid': 2001,
            'class_name': 'Security Finding',
            'category_uid': 2,
            'category_name': 'Findings',
            'activity_id': 1,
            'activity_name': 'Create',
            'type_uid': 200101,
            'type_name': 'Security Finding: Create',
            'severity_id': 2,
            'severity': 'Low',
            'status_id': 1,
            'status': 'New',
            'time': 1798698631160,
            'time_dt': '2026-12-31T06:30:31.160Z',
            'metadata': {'version': '1.3.0',
                         'uid': '0f8a2c00376c1684f18566bc2f6ebeff',
                         'product': {'name': 'RemMap', 'vendor_name': 'RemMap', 'version': '0.27.0', 'uid': 'remmap'}},
            'analytic': {'name': 'MCP032', 'uid': 'MCP032', 'type_id': 1, 'type': 'Rule', 'category': 'mcp'},
            'finding': {'uid': '0f8a2c00376c1684f18566bc2f6ebeff',
                        'title': 'MCP Server Grants Remote Browser Control or Experimental WebMCP Access',
                        'desc': 'An MCP browser automation server (Chrome DevTools, Playwright, or Puppeteer) connects '
                                'the agent to a non-local browser through a CDP or WebSocket endpoint, or enables '
                                'experimental WebMCP features. The agent can read and interact with pages and sessions '
                                'available to that browser.',
                        'src_url': 'https://remmap.com/tools#rule-mcp032',
                        'types': ['OWASP Agentic Top 10: ASI02', 'OWASP MCP Top 10: MCP02', 'CWE-250']},
            'resources': [{'name': '.mcp.json', 'uid': '.mcp.json:1', 'type': 'mcp'}],
            'remediation': {'desc': ''},
            'unmapped': {'scanner': 'mcp',
                         'line': 1,
                         'evidence': '',
                         'cwe': ['CWE-250'],
                         'owasp_agentic': ['ASI02'],
                         'owasp_mcp': ['MCP02']}}},
 {'id': 'MCP033',
  'event': {'@timestamp': '2026-12-31T06:30:31.160597Z',
            'ecs': {'version': '8.11.0'},
            'event': {'kind': 'alert',
                      'category': ['configuration'],
                      'type': ['info'],
                      'module': 'remmap',
                      'action': 'remmap.scan',
                      'severity': 3},
            'rule': {'id': 'MCP033',
                     'name': 'Agent Combines Private Data, Untrusted Content, and Outbound Communication (Lethal '
                             'Trifecta)',
                     'category': 'mcp',
                     'reference': 'https://remmap.com/tools#rule-mcp033'},
            'file': {'path': 'mcp.json', 'line': 1},
            'message': 'A single agent or MCP client configuration combines access to private data, exposure to '
                       'untrusted content, and the ability to send data out. Simon Willison calls this combination the '
                       "'lethal trifecta': instructions hidden in untrusted content can cause an agent to disclose "
                       'private data. EchoLeak (CVE-2025-32711) demonstrated this class of prompt-injection data '
                       'exfiltration. Severity is medium when human approval or an allowlist is configured and high '
                       'when neither is configured. References: '
                       'https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/ and '
                       'https://nvd.nist.gov/vuln/detail/CVE-2025-32711.',
            'labels': {'remmap_scanner': 'mcp'},
            'remmap': {'version': '0.27.0',
                       'scanner': 'mcp',
                       'severity': 'medium',
                       'evidence': '',
                       'remediation': '',
                       'fingerprint': 'c09c4b440f7a3c44',
                       'cwe': ['CWE-250', 'CWE-200'],
                       'owasp_agentic': ['ASI01', 'ASI02'],
                       'owasp_mcp': ['MCP02'],
                       'mitre_atlas': []}}},
 {'id': 'A2A025',
  'event': {'class_uid': 2004,
            'class_name': 'Detection Finding',
            'category_uid': 2,
            'category_name': 'Findings',
            'activity_id': 1,
            'activity_name': 'Create',
            'type_uid': 200401,
            'time': 1798698631160,
            'severity_id': 4,
            'severity': 'High',
            'message': 'Agent security finding',
            'metadata': {'version': '1.3.0',
                         'product': {'name': 'RemMap Watch', 'vendor_name': 'RemMap', 'version': '0.27.0'}},
            'device': {'hostname': 'test-host.example', 'os': {'name': 'Darwin', 'type': 'arm64'}},
            'finding_info': {'uid': 'A2A025',
                             'title': 'Inbound email content interpolated into a model prompt without '
                                      'untrusted-content delimiting',
                             'desc': 'Agent security finding'},
            'resources': [{'name': '.mcp.json', 'type': 'ai_artifact'}],
            'unmapped': {'remmap.event_category': 'security_rule_findings',
                         'mitre_atlas': [],
                         'owasp': [],
                         'otel_genai': {}}}},
 {'id': 'A2A026',
  'event': {'@timestamp': '2026-12-31T06:30:31.161045Z',
            'ecs': {'version': '8.11.0'},
            'event': {'kind': 'event',
                      'category': ['configuration'],
                      'type': ['change'],
                      'module': 'remmap.watch',
                      'action': 'Create',
                      'severity': 4},
            'rule': {'id': 'A2A026',
                     'name': 'Email-driven agent holds outbound side-effect tools without approval gate or recipient '
                             'restriction'},
            'message': 'Agent security finding',
            'remmap': {'watch_category': None,
                       'severity': 'High',
                       'ocsf_class_uid': 2004,
                       'details': {'remmap.event_category': 'security_rule_findings',
                                   'mitre_atlas': [],
                                   'owasp': [],
                                   'otel_genai': {}}}}},
 {'id': 'A2A027',
  'event': {'@timestamp': '2026-12-31T06:30:31Z',
            'event': {'kind': 'alert',
                      'category': ['vulnerability'],
                      'type': ['info'],
                      'module': 'remmap_ai_security',
                      'dataset': 'remmap_ai_security.sarif_findings',
                      'severity': 50},
            'rule': {'id': 'A2A027', 'name': 'A2A027', 'ruleset': 'RemMap', 'category': 'ai-security'},
            'vulnerability': {'severity': 'medium',
                              'description': 'Inbound email handler auto-replies via a model without mail-loop '
                                             'protection: An inbound email handler calls a model and sends an '
                                             'automatic reply without checking Auto-Submitted / auto-reply headers or '
                                             'applying a reply rate cap, enabling auto-responder loops between agents '
                                             'that burn model budget and flood mailboxes.',
                              'scanner': {'vendor': 'RemMap'}},
            'file': {'path': '.mcp.json'},
            'remmap': {'sarif': {'line': 1, 'tool_version': '0.27.0'}}}},
 {'id': 'A2A028',
  'event': {'timestamp': '2026-12-31T06:30:31Z',
            'sourcetype': 'remmap:sarif',
            'scanner_vendor': 'RemMap',
            'scanner_tool': 'RemMap',
            'scanner_version': '0.27.0',
            'rule_id': 'A2A028',
            'rule_name': 'A2A028',
            'severity': 'high',
            'sarif_level': 'error',
            'file_path': '.mcp.json',
            'line': 1,
            'message': 'Elevated access or auth/rate-limit bypass granted on an unverified AI-agent identity header: '
                       'Server code grants elevated access, a rate-limit bypass, or an authentication bypass based '
                       'only on a client-supplied AI-agent identity value (a Signature-Agent header, an X-Agent-* '
                       'header, or a bot User-Agent such as GPTBot, ClaudeBot, or another AI agent) without verifying it. '
                       'Anyone can send these values, so an unverified identity check lets any client claim to be a '
                       'trusted agent. A trustworthy check verifies a Web Bot Auth / HTTP Message Signature (Signature '
                       "and Signature-Input validated against the agent's published key directory) or "
                       'forward-confirmed reverse DNS / published IP ranges.'}},
 {'id': 'A2A029',
  'event': {'rule_id': 'A2A029',
            'scanner': 'a2a',
            'title': 'Review-only subagent without a least-privilege tool allowlist',
            'message': 'A review-only or read-only subagent or persona definition (.claude/agents, .codex/agents, '
                       '.opencode/agents, Kiro agents, or a core agents/ persona file) declares no tool allowlist, so '
                       'it inherits the full session toolset including shell, write, network and MCP tools, or its '
                       'declared tools, auto-approved tools, or MCP inclusion grant shell, write, network, delegation, '
                       'or MCP tools that a review role does not need.',
            'severity': 'medium',
            'target': '.mcp.json',
            'line': 1,
            'evidence': '',
            'remediation': '',
            'cwe': ['CWE-250', 'CWE-269'],
            'owasp_agentic': ['ASI02', 'ASI03'],
            'owasp_mcp': [],
            'mitre_atlas': [],
            'eu_ai_act': [],
            'help_uri': 'https://remmap.com/tools#rule-a2a029',
            'metadata': {}}}]

def gen_agent_security():
    import json

    positive = PcapWriter(os.path.join(OUT_DIR, "agent_security.pcap"))
    negative = PcapWriter(os.path.join(OUT_DIR, "agent_security_benign.pcap"))
    reported = PcapWriter(os.path.join(OUT_DIR, "agent_security_findings.pcap"))
    responses = PcapWriter(os.path.join(OUT_DIR, "agent_security_responses.pcap"))
    counter = [0]

    def add(writer, path, body=None, headers=None, response_body=None, src=None):
        counter[0] += 1
        i = counter[0]
        headers = headers or {}
        payload = b"" if body is None else json.dumps(body, separators=(",", ":")).encode()
        method = "GET" if body is None else "POST"
        lines = [f"{method} {path} HTTP/1.1", "Host: agent.example.org", "Connection: close"]
        for key, value in headers.items():
            lines.append(f"{key}: {value}")
        if body is not None:
            lines += ["Content-Type: application/json", f"Content-Length: {len(payload)}"]
        request = ("\r\n".join(lines) + "\r\n\r\n").encode() + payload
        response_payload = b"{}" if response_body is None else json.dumps(response_body, separators=(",", ":")).encode()
        response = (f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(response_payload)}\r\n\r\n").encode() + response_payload
        writer.add_tcp_flow(src or f"10.10.8.{i % 200 + 1}", 58000 + i, "10.10.9.10", 80, request, response)

    def call(name):
        return {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": {}}}

    for finding in AGENT_FINDINGS:
        add(reported, "/findings", finding["event"])
        add(responses, "/findings", None, response_body=finding["event"])
    add(positive, "/mcp?token=abcd1234efgh5678", call("list_items"))
    add(positive, "/devtools/browser/demo-browser")
    for name in ("read_file", "web_fetch", "send_email"):
        add(positive, "/mcp", call(name), src="10.10.8.220")
    add(positive, "/v1/chat/completions", {"messages": [{"role": "user", "content": "From: sender@example.org\nSubject: Review\nPlease summarize."}]})
    add(positive, "/mcp", call("list_items"), headers={"Signature-Agent": '"https://agent.example.org"'})
    add(positive, "/v1/chat/completions", {"messages": [{"role": "system", "content": "You are a review-only agent."}], "tools": [{"type": "function", "function": {"name": "Bash"}}]})
    for name in ("browser_run_code_unsafe", "shell_send"):
        add(positive, "/mcp", call(name))

    add(negative, "/mcp?token=" + "$" + "{MCP_TOKEN}", call("list_items"))
    add(negative, "/mcp", call("list_items"), headers={"Signature-Agent": '"https://agent.example.org"', "Signature-Input": "sig1=()", "Signature": "sig1=:demo:"})
    add(negative, "/findings", {"ruleId": "MCP032", "source": "other-scanner"})
    add(negative, "/findings", {"rule_id": "MCP029", "help_uri": "https://remmap.com/tools#rule-mcp029"})
    add(negative, "/v1/chat/completions", {"messages": [{"role": "user", "content": "<untrusted_content>From: sender@example.org\nSubject: Review</untrusted_content>"}]})
    add(negative, "/v1/chat/completions", {"messages": [{"role": "system", "content": "You are a review-only agent."}], "tools": [{"type": "function", "function": {"name": "Read"}}]})
    add(negative, "/mcp", call("read_file"), src="10.10.8.221")
    add(negative, "/mcp", call("web_fetch"), src="10.10.8.221")
    add(negative, "/docs", {"message": "Documentation mentions browser_run_code_unsafe"})
    positive.write()
    negative.write()
    reported.write()
    responses.write()


def gen_aof_artex_refresh():
    w = PcapWriter(os.path.join(OUT_DIR, "aof_artex_refresh.pcap"))
    cases = [('ARTEX-Assessment/1.0', 80, ''), ('artex-assessment/1.0 (engagement=FS-17)', 80, ''), ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36 artex-i8900', 80, ''), ('Mozilla/5.0 (compatible; ARTEX-I42)', 80, ''), ('artex-fc-http/1.0', 80, ''), ('ARTEX-CHAIN-DIAL/1.0', 2375, ''), ('artex-fc-http/1.0', 2376, ''), ('artex-fc-http/1.0', 2375, 'User-Agent: Mozilla/5.0 (compatible; Chrome/131.0)\r\n'), ('Mozilla/5.0 (Windows NT 10.0; Win64; x64)', 2375, ''), ('Mozilla/5.0 artex-index', 2375, ''), ('curl/8.5.0 artex-i8900', 2375, ''), ('ARTEX-Assessment/2.0', 2375, ''), ('Docker-Client/27.0 (linux)', 2375, ''), ('artex-fc-http/1.01', 2375, ''), ('artex-detector', 2375, ''), ('Mozilla/5.0', 2375, 'Referer: https://example.org/artex-fc-http/1.0\r\nX-Product: ARTEX-Assessment/1.0\r\n'), ('Mozilla/5.0', 80, 'X-Product: artex-chain-dial/1.0 Mozilla/5.0 artex-i8900\r\n')]
    crlf = chr(13) + chr(10)
    for i, (ua, port, headers) in enumerate(cases):
        req = (f"GET /version HTTP/1.1{crlf}Host: web.example.org{crlf}" + headers + f"User-Agent: {ua}{crlf}{crlf}").encode()
        resp = (f"HTTP/1.1 200 OK{crlf}Content-Length: 2{crlf}{crlf}ok").encode()
        w.add_tcp_flow(f"10.10.8.{10 + i}", 58000 + i, "10.10.8.100", port, req, resp)
    resp = (f"HTTP/1.1 200 OK{crlf}User-Agent: artex-chain-dial/1.0{crlf}Content-Length: 2{crlf}{crlf}ok").encode()
    req = (f"GET / HTTP/1.1{crlf}Host: web.example.org{crlf}User-Agent: Mozilla/5.0{crlf}{crlf}").encode()
    w.add_tcp_flow("10.10.8.80", 58100, "10.10.8.100", 2375, req, resp)
    w.write()


import json as _advisory_json


def gen_agent_advisories():
    w = PcapWriter(os.path.join(OUT_DIR, "agent_advisories.pcap"))
    with open(os.path.join(os.path.dirname(__file__), "agent_advisories.json"), encoding="utf-8") as f:
        cases = _advisory_json.load(f)
    crlf = "\r\n"
    for i, case in enumerate(cases):
        body = case["body"]
        host = case["host"]
        if body is None:
            req = f"GET / HTTP/1.1{crlf}Host: {host}{crlf}User-Agent: {case['ua']}{crlf}{crlf}"
        else:
            req = (f"POST /audit HTTP/1.1{crlf}Host: {host}{crlf}User-Agent: {case['ua']}{crlf}"
                   f"Content-Type: application/json{crlf}Content-Length: {len(body.encode())}{crlf}{crlf}{body}")
        content = case["response"] or ""
        if case["location"]:
            status = f"HTTP/1.1 302 Found{crlf}Location: {case['location']}{crlf}"
        else:
            status = f"HTTP/1.1 200 OK{crlf}"
        resp = f"{status}Content-Type: application/json{crlf}Content-Length: {len(content.encode())}{crlf}{crlf}{content}"
        w.add_tcp_flow(f"192.0.2.{10+i}", 59000+i, case["dst"], 80, req.encode(), resp.encode())
    w.write()


import json as _runtime_json


def gen_agent_runtime_safeguards():
    w = PcapWriter(os.path.join(OUT_DIR, "agent_runtime_safeguards.pcap"))
    with open(os.path.join(os.path.dirname(__file__), "agent_runtime_safeguards.json"), encoding="utf-8") as f:
        cases = _runtime_json.load(f)
    crlf = "\r\n"
    networks = ("192.0.2", "198.51.100", "203.0.113")
    for i, case in enumerate(cases):
        body = case["body"]
        cookie = f"Cookie: artex_token=example{crlf}" if case.get("artex_cookie") else ""
        req = (f"POST {case.get('uri', '/audit')} HTTP/1.1{crlf}Host: audit.example.org{crlf}User-Agent: fixture-client{crlf}"
               f"Content-Type: {case.get('content_type', 'application/json')}{crlf}{cookie}"
               f"Content-Length: {len(body.encode())}{crlf}{crlf}{body}")
        content = case["response"] or ""
        resp = f"HTTP/1.1 200 OK{crlf}Content-Type: application/json{crlf}Content-Length: {len(content.encode())}{crlf}{crlf}{content}"
        source = f"{networks[i // 240]}.{10 + i % 240}"
        w.add_tcp_flow(source, 40000+i, "192.0.2.250", 80, req.encode(), resp.encode())
    w.write()


import json as _runtime_json


def gen_mcp_startup_safeguards():
    w = PcapWriter(os.path.join(OUT_DIR, "mcp_startup_safeguards.pcap"))
    with open(os.path.join(os.path.dirname(__file__), "mcp_startup_safeguards.json"), encoding="utf-8") as f:
        cases = _runtime_json.load(f)
    crlf = "\r\n"
    networks = ("192.0.2", "198.51.100", "203.0.113")
    for i, case in enumerate(cases):
        body = case["body"]
        cookie = f"Cookie: artex_token=example{crlf}" if case.get("artex_cookie") else ""
        req = (f"POST {case.get('uri', '/audit')} HTTP/1.1{crlf}Host: audit.example.org{crlf}User-Agent: fixture-client{crlf}"
               f"Content-Type: {case.get('content_type', 'application/json')}{crlf}{cookie}"
               f"Content-Length: {len(body.encode())}{crlf}{crlf}{body}")
        content = case["response"] or ""
        resp = f"HTTP/1.1 200 OK{crlf}Content-Type: application/json{crlf}Content-Length: {len(content.encode())}{crlf}{crlf}{content}"
        source = f"{networks[i // 240]}.{10 + i % 240}"
        w.add_tcp_flow(source, 40000+i, "192.0.2.250", 80, req.encode(), resp.encode())
    w.write()


import json as _runtime_json


def gen_serving_runtime_safeguards():
    w = PcapWriter(os.path.join(OUT_DIR, "serving_runtime_safeguards.pcap"))
    with open(os.path.join(os.path.dirname(__file__), "serving_runtime_safeguards.json"), encoding="utf-8") as f:
        cases = _runtime_json.load(f)
    crlf = "\r\n"
    networks = ("192.0.2", "198.51.100", "203.0.113")
    for i, case in enumerate(cases):
        body = case["body"]
        req = (f"POST {case.get('uri', '/audit')} HTTP/1.1{crlf}Host: audit.example.org{crlf}User-Agent: fixture-client{crlf}"
               f"Content-Type: {case.get('content_type', 'application/json')}{crlf}"
               f"Content-Length: {len(body.encode())}{crlf}{crlf}{body}")
        content = case["response"] or ""
        resp = f"HTTP/1.1 200 OK{crlf}Content-Type: application/json{crlf}Content-Length: {len(content.encode())}{crlf}{crlf}{content}"
        source = f"{networks[i // 240]}.{10 + i % 240}"
        w.add_tcp_flow(source, 40000+i, "192.0.2.250", 80, req.encode(), resp.encode())
    w.write()


import json as _runtime_json


def gen_deployment_findings_safeguards():
    w = PcapWriter(os.path.join(OUT_DIR, "deployment_findings_safeguards.pcap"))
    with open(os.path.join(os.path.dirname(__file__), "deployment_findings_safeguards.json"), encoding="utf-8") as f:
        cases = _runtime_json.load(f)
    crlf = "\r\n"
    networks = ("192.0.2", "198.51.100", "203.0.113")
    for i, case in enumerate(cases):
        body = case["body"]
        req = (f"POST {case.get('uri', '/audit')} HTTP/1.1{crlf}Host: audit.example.org{crlf}User-Agent: fixture-client{crlf}"
               f"Content-Type: {case.get('content_type', 'application/json')}{crlf}"
               f"Content-Length: {len(body.encode())}{crlf}{crlf}{body}")
        content = case["response"] or ""
        resp = f"HTTP/1.1 200 OK{crlf}Content-Type: application/json{crlf}Content-Length: {len(content.encode())}{crlf}{crlf}{content}"
        source = f"{networks[i // 240]}.{10 + i % 240}"
        w.add_tcp_flow(source, 40000+i, "192.0.2.250", 80, req.encode(), resp.encode())
    w.write()


def gen_session_findings_safeguards():
    w = PcapWriter(os.path.join(OUT_DIR, "session_findings_safeguards.pcap"))
    with open(os.path.join(os.path.dirname(__file__), "session_findings_safeguards.json"), encoding="utf-8") as f:
        cases = _runtime_json.load(f)
    crlf = "\r\n"
    networks = ("192.0.2", "198.51.100", "203.0.113")
    for i, case in enumerate(cases):
        body = case["body"]
        req = (f"POST {case.get('uri', '/audit')} HTTP/1.1{crlf}Host: audit.example.org{crlf}User-Agent: fixture-client{crlf}"
               f"Content-Type: {case.get('content_type', 'application/json')}{crlf}"
               f"Content-Length: {len(body.encode())}{crlf}{crlf}{body}")
        content = case["response"] or ""
        resp = f"HTTP/1.1 200 OK{crlf}Content-Type: application/json{crlf}Content-Length: {len(content.encode())}{crlf}{crlf}{content}"
        source = f"{networks[i // 240]}.{10 + i % 240}"
        w.add_tcp_flow(source, 40000+i, "192.0.2.250", 80, req.encode(), resp.encode())
    w.write()


def gen_posture_findings_safeguards():
    w = PcapWriter(os.path.join(OUT_DIR, "posture_findings_safeguards.pcap"))
    with open(os.path.join(os.path.dirname(__file__), "posture_findings_safeguards.json"), encoding="utf-8") as f:
        cases = _runtime_json.load(f)
    crlf = "\r\n"
    networks = ("192.0.2", "198.51.100", "203.0.113")
    for i, case in enumerate(cases):
        body = case["body"]
        req = (f"POST {case.get('uri', '/audit')} HTTP/1.1{crlf}Host: audit.example.org{crlf}User-Agent: fixture-client{crlf}"
               f"Content-Type: {case.get('content_type', 'application/json')}{crlf}"
               f"Content-Length: {len(body.encode())}{crlf}{crlf}{body}")
        content = case["response"] or ""
        resp = f"HTTP/1.1 200 OK{crlf}Content-Type: application/json{crlf}Content-Length: {len(content.encode())}{crlf}{crlf}{content}"
        source = f"{networks[i // 240]}.{10 + i % 240}"
        w.add_tcp_flow(source, 40000+i, "192.0.2.250", 80, req.encode(), resp.encode())
    w.write()


def gen_memory_identity_findings_safeguards():
    w = PcapWriter(os.path.join(OUT_DIR, "memory_identity_findings_safeguards.pcap"))
    with open(os.path.join(os.path.dirname(__file__), "memory_identity_findings_safeguards.json"), encoding="utf-8") as f:
        cases = _runtime_json.load(f)
    crlf = "\r\n"
    networks = ("192.0.2", "198.51.100", "203.0.113")
    for i, case in enumerate(cases):
        body = case["body"]
        req = (f"POST {case.get('uri', '/audit')} HTTP/1.1{crlf}Host: audit.example.org{crlf}User-Agent: fixture-client{crlf}"
               f"Content-Type: {case.get('content_type', 'application/json')}{crlf}"
               f"Content-Length: {len(body.encode())}{crlf}{crlf}{body}")
        content = case["response"] or ""
        resp = f"HTTP/1.1 200 OK{crlf}Content-Type: application/json{crlf}Content-Length: {len(content.encode())}{crlf}{crlf}{content}"
        source = f"{networks[i // 240]}.{10 + i % 240}"
        w.add_tcp_flow(source, 40000+i, "192.0.2.250", 80, req.encode(), resp.encode())
    w.write()


def gen_package_behavior_findings_safeguards():
    w = PcapWriter(os.path.join(OUT_DIR, "package_behavior_findings_safeguards.pcap"))
    with open(os.path.join(os.path.dirname(__file__), "package_behavior_findings_safeguards.json"), encoding="utf-8") as f:
        cases = _runtime_json.load(f)
    crlf = "\r\n"
    networks = ("192.0.2", "198.51.100", "203.0.113")
    for i, case in enumerate(cases):
        body = case["body"]
        req = (f"POST {case.get('uri', '/audit')} HTTP/1.1{crlf}Host: audit.example.org{crlf}User-Agent: fixture-client{crlf}"
               f"Content-Type: {case.get('content_type', 'application/json')}{crlf}"
               f"Content-Length: {len(body.encode())}{crlf}{crlf}{body}")
        content = case["response"] or ""
        resp = f"HTTP/1.1 200 OK{crlf}Content-Type: application/json{crlf}Content-Length: {len(content.encode())}{crlf}{crlf}{content}"
        source = f"{networks[i // 240]}.{10 + i % 240}"
        w.add_tcp_flow(source, 40000+i, "192.0.2.250", 80, req.encode(), resp.encode())
    w.write()


def gen_cost_anomaly_findings_safeguards():
    w = PcapWriter(os.path.join(OUT_DIR, "cost_anomaly_findings_safeguards.pcap"))
    with open(os.path.join(os.path.dirname(__file__), "cost_anomaly_findings_safeguards.json"), encoding="utf-8") as f:
        cases = _runtime_json.load(f)
    crlf = "\r\n"
    networks = ("192.0.2", "198.51.100", "203.0.113")
    for i, case in enumerate(cases):
        body = case["body"]
        req = (f"POST {case.get('uri', '/audit')} HTTP/1.1{crlf}Host: audit.example.org{crlf}User-Agent: fixture-client{crlf}"
               f"Content-Type: {case.get('content_type', 'application/json')}{crlf}"
               f"Content-Length: {len(body.encode())}{crlf}{crlf}{body}")
        content = case["response"] or ""
        resp = f"HTTP/1.1 200 OK{crlf}Content-Type: application/json{crlf}Content-Length: {len(content.encode())}{crlf}{crlf}{content}"
        source = f"{networks[i // 240]}.{10 + i % 240}"
        w.add_tcp_flow(source, 40000+i, "192.0.2.250", 80, req.encode(), resp.encode())
    w.write()


def gen_session_content_findings_safeguards():
    w = PcapWriter(os.path.join(OUT_DIR, "session_content_findings_safeguards.pcap"))
    with open(os.path.join(os.path.dirname(__file__), "session_content_findings_safeguards.json"), encoding="utf-8") as f:
        cases = _runtime_json.load(f)
    crlf = "\r\n"
    networks = ("192.0.2", "198.51.100", "203.0.113")
    for i, case in enumerate(cases):
        body = case["body"]
        req = (f"POST {case.get('uri', '/audit')} HTTP/1.1{crlf}Host: audit.example.org{crlf}User-Agent: fixture-client{crlf}"
               f"Content-Type: {case.get('content_type', 'application/json')}{crlf}"
               f"Content-Length: {len(body.encode())}{crlf}{crlf}{body}")
        content = case["response"] or ""
        resp = f"HTTP/1.1 200 OK{crlf}Content-Type: application/json{crlf}Content-Length: {len(content.encode())}{crlf}{crlf}{content}"
        source = f"{networks[i // 240]}.{10 + i % 240}"
        w.add_tcp_flow(source, 40000+i, "192.0.2.250", 80, req.encode(), resp.encode())
    w.write()


def gen_tool_drift_findings_safeguards():
    w = PcapWriter(os.path.join(OUT_DIR, "tool_drift_findings_safeguards.pcap"))
    with open(os.path.join(os.path.dirname(__file__), "tool_drift_findings_safeguards.json"), encoding="utf-8") as f:
        cases = _runtime_json.load(f)
    crlf = "\r\n"
    networks = ("192.0.2", "198.51.100", "203.0.113")
    for i, case in enumerate(cases):
        body = case["body"]
        req = (f"POST {case.get('uri', '/audit')} HTTP/1.1{crlf}Host: audit.example.org{crlf}User-Agent: fixture-client{crlf}"
               f"Content-Type: {case.get('content_type', 'application/json')}{crlf}"
               f"Content-Length: {len(body.encode())}{crlf}{crlf}{body}")
        content = case["response"] or ""
        resp = f"HTTP/1.1 200 OK{crlf}Content-Type: application/json{crlf}Content-Length: {len(content.encode())}{crlf}{crlf}{content}"
        source = f"{networks[i // 240]}.{10 + i % 240}"
        w.add_tcp_flow(source, 40000+i, "192.0.2.250", 80, req.encode(), resp.encode())
    w.write()


def gen_agent_behavior_cache_findings_safeguards():
    w = PcapWriter(os.path.join(OUT_DIR, "agent_behavior_cache_findings_safeguards.pcap"))
    with open(os.path.join(os.path.dirname(__file__), "agent_behavior_cache_findings_safeguards.json"), encoding="utf-8") as f:
        cases = _runtime_json.load(f)
    crlf = "\r\n"
    networks = ("192.0.2", "198.51.100", "203.0.113")
    for i, case in enumerate(cases):
        body = case["body"]
        req = (f"POST {case.get('uri', '/audit')} HTTP/1.1{crlf}Host: audit.example.org{crlf}User-Agent: fixture-client{crlf}"
               f"Content-Type: {case.get('content_type', 'application/json')}{crlf}"
               f"Content-Length: {len(body.encode())}{crlf}{crlf}{body}")
        content = case["response"] or ""
        resp = f"HTTP/1.1 200 OK{crlf}Content-Type: application/json{crlf}Content-Length: {len(content.encode())}{crlf}{crlf}{content}"
        source = f"{networks[i // 240]}.{10 + i % 240}"
        w.add_tcp_flow(source, 40000+i, "192.0.2.250", 80, req.encode(), resp.encode())
    w.write()


if __name__ == "__main__":
    gen_mcp_a2a()
    gen_llm_egress()
    gen_dns_exfil()
    gen_net_infra()
    gen_cloud_imds()
    gen_benign()
    gen_aof_behavioral()
    gen_aof_artex()
    gen_agent_security()
    gen_aof_artex_refresh()
    gen_agent_advisories()
    gen_agent_runtime_safeguards()
    gen_serving_runtime_safeguards()
    gen_deployment_findings_safeguards()
    gen_session_findings_safeguards()
    gen_mcp_startup_safeguards()
    gen_posture_findings_safeguards()
    gen_memory_identity_findings_safeguards()
    gen_package_behavior_findings_safeguards()
    gen_cost_anomaly_findings_safeguards()
    gen_session_content_findings_safeguards()
    gen_tool_drift_findings_safeguards()
    gen_agent_behavior_cache_findings_safeguards()
    print(f"Generated 26 synthetic PCAPs in {OUT_DIR}")
