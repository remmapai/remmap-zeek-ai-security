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


if __name__ == "__main__":
    gen_mcp_a2a()
    gen_llm_egress()
    gen_dns_exfil()
    gen_net_infra()
    gen_cloud_imds()
    gen_benign()
    gen_aof_behavioral()
    gen_aof_artex()
    print(f"Generated 8 synthetic PCAPs in {OUT_DIR}")
