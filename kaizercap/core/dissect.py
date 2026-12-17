"""Protocol dissection into plain dicts for the UI.

This is deliberately not a full Wireshark clone. It produces the same three
things Wireshark gives you per packet - a one-line summary, a layer/field tree,
and the raw bytes - plus enough metadata to filter on. Around forty protocols
are handled explicitly; everything else falls back to a generic view.
"""

from __future__ import annotations

import base64
import re
import struct
from typing import Any

from .. import util

MAX_RAW = 65536

PROTO_COLORS = {
    "TCP": "#7fd1ff",
    "UDP": "#8fe3c0",
    "ICMP": "#ffd166",
    "ARP": "#ff9ecb",
    "DNS": "#c9a6ff",
    "DHCP": "#ffb066",
    "HTTP": "#4ade80",
    "TLS": "#9ad0ff",
    "FTP": "#ff8a80",
    "SMTP": "#ffcf70",
    "POP3": "#ffab91",
    "IMAP": "#ffab91",
    "SMB": "#e0b0ff",
    "MDNS": "#c9a6ff",
    "LLMNR": "#c9a6ff",
    "NBNS": "#c9a6ff",
    "SSDP": "#b0e0ff",
    "QUIC": "#9ad0ff",
    "IGMP": "#ffd166",
    "IPv6": "#8fd3ff",
    "OTHER": "#aab4c0",
}

_PORT_HINTS = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    67: "dhcp", 68: "dhcp", 69: "tftp", 80: "http", 88: "kerberos", 110: "pop3",
    111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "nbns", 138: "nbds", 139: "netbios",
    143: "imap", 161: "snmp", 162: "snmptrap", 179: "bgp", 389: "ldap", 443: "https",
    445: "smb", 464: "kpasswd", 465: "smtps", 500: "isakmp", 512: "exec", 513: "login",
    514: "syslog", 515: "lpd", 548: "afp", 554: "rtsp", 587: "submission", 631: "ipp",
    636: "ldaps", 873: "rsync", 902: "vmware", 993: "imaps", 995: "pop3s",
    1080: "socks", 1433: "mssql", 1521: "oracle", 1723: "pptp", 1883: "mqtt",
    1900: "ssdp", 2049: "nfs", 2375: "docker", 2376: "docker-tls", 3306: "mysql",
    3389: "rdp", 4444: "metasploit", 5060: "sip", 5353: "mdns", 5432: "postgres",
    5555: "adb", 5900: "vnc", 5985: "winrm", 5986: "winrm-tls", 6379: "redis",
    6667: "irc", 8080: "http-alt", 8443: "https-alt", 9090: "websocket",
    9200: "elasticsearch", 27017: "mongodb",
}


def service_for_port(port: int) -> str:
    return _PORT_HINTS.get(int(port), "")


# --------------------------------------------------------------------------- #
# L4 payload classification
# --------------------------------------------------------------------------- #
_TLS_HS = {0x14, 0x15, 0x16, 0x17}
_HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ",
                  b"PATCH ", b"CONNECT ", b"TRACE ")


def classify_payload(payload: bytes, sport: int, dport: int) -> str:
    if not payload:
        return ""
    if payload.startswith(b"HTTP/"):
        return "HTTP"
    if payload[:8] in _HTTP_METHODS or any(payload.startswith(m) for m in _HTTP_METHODS):
        return "HTTP"
    if payload[:2] in (b"SSH-",):
        return "SSH"
    if payload[:3] in (b"220", b"EHLO", b"HELO", b"250 "):
        return "SMTP"
    if payload[:4] in (b"+OK ", b"-ERR"):
        return "POP3"
    if payload[:6] in (b"* OK\r\n", b"* OK [", b"* BYE "):
        return "IMAP"
    if payload.startswith(b"\xff\xfb") or payload.startswith(b"\xff\xfd"):
        return "TELNET"
    if payload[:4] == b"\x00\x00\x00\x00" and len(payload) > 8:
        return "SMB"
    if len(payload) > 6 and payload[5] == 0x01 and payload[0] in (0x13, 0x14, 0x15, 0x16, 0x17):
        return "TLS"
    if len(payload) > 5 and payload[0] == 0x16 and 0x03 in (payload[1],):
        return "TLS"
    if sport in (443, 8443) or dport in (443, 8443):
        return "TLS"
    if payload.startswith(b"RFB "):
        return "VNC"
    return ""


# --------------------------------------------------------------------------- #
# field extraction
# --------------------------------------------------------------------------- #
def _jsonable(value: Any) -> Any:
    if isinstance(value, (bytes, bytearray)):
        try:
            text = bytes(value).decode("utf-8")
            if text.isprintable():
                return text
        except Exception:
            pass
        return "0x" + bytes(value).hex()
    if isinstance(value, (list, tuple)):
        return [_jsonable(v) for v in value]
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    return value


def _layer_fields(layer: Any) -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    try:
        names = getattr(layer, "fields_desc", None) or []
        for fd in names:
            fname = getattr(fd, "name", None)
            if not fname:
                continue
            try:
                val = getattr(layer, fname)
            except Exception:
                continue
            if val is None:
                continue
            if fname in ("payload", "underlayer"):
                continue
            out.append((fname, _jsonable(val)))
    except Exception:
        pass
    try:
        raw = bytes(layer)
        if raw:
            out.append(("raw_len", len(raw)))
    except Exception:
        pass
    return out


def _decode_tcp_flags(flags: Any) -> str:
    try:
        n = int(flags)
    except Exception:
        return str(flags)
    names = [(0x01, "F"), (0x02, "S"), (0x04, "R"), (0x08, "P"), (0x10, "A"),
             (0x20, "U"), (0x40, "E"), (0x80, "C")]
    return "".join(label for bit, label in names if n & bit) or "-"


def _http_summary(payload: bytes, truncated: int = 160) -> str:
    try:
        text = payload[:truncated].decode("latin-1", "replace")
        first = text.split("\r\n", 1)[0]
        return first
    except Exception:
        return ""


def _tls_summary(payload: bytes) -> str:
    try:
        if len(payload) < 6:
            return "TLS"
        ctype = payload[0]
        major, minor = payload[1], payload[2]
        length = struct.unpack("!H", payload[3:5])[0]
        names = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "ApplicationData"}
        kind = names.get(ctype, f"Type{ctype}")
        detail = ""
        if ctype == 22 and len(payload) > 5 and payload[5] == 1:
            detail = " ClientHello"
            sni = _tls_sni(payload)
            if sni:
                detail += f" SNI={sni}"
        elif ctype == 22 and len(payload) > 5 and payload[5] == 2:
            detail = " ServerHello"
        return f"TLSv{major}.{minor} {kind}{detail} Len={length}"
    except Exception:
        return "TLS"


def _tls_sni(payload: bytes) -> str:
    try:
        # skip record header(5) + handshake header(4) + version(2) + random(32)
        idx = 5 + 4 + 2 + 32
        if idx >= len(payload):
            return ""
        sid_len = payload[idx]
        idx += 1 + sid_len
        if idx + 2 > len(payload):
            return ""
        cs_len = struct.unpack("!H", payload[idx:idx + 2])[0]
        idx += 2 + cs_len
        if idx >= len(payload):
            return ""
        comp_len = payload[idx]
        idx += 1 + comp_len
        if idx + 2 > len(payload):
            return ""
        ext_total = struct.unpack("!H", payload[idx:idx + 2])[0]
        idx += 2
        end = min(len(payload), idx + ext_total)
        while idx + 4 <= end:
            etype, elen = struct.unpack("!HH", payload[idx:idx + 4])
            idx += 4
            if etype == 0 and idx + elen <= len(payload):
                block = payload[idx:idx + elen]
                if len(block) >= 5:
                    name_len = struct.unpack("!H", block[3:5])[0]
                    return block[5:5 + name_len].decode("latin-1", "replace")
            idx += elen
    except Exception:
        return ""
    return ""


def _dns_summary(pkt: Any) -> str:
    try:
        dns = pkt["DNS"]
        names = []
        q = dns.qd
        guard = 0
        while q is not None and guard < 8:
            guard += 1
            name = getattr(q, "qname", b"")
            if isinstance(name, bytes):
                name = name.decode("utf-8", "ignore")
            if name:
                qtype = int(getattr(q, "qtype", 1) or 1)
                tname = {1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT",
                         12: "PTR", 6: "SOA", 33: "SRV", 65: "HTTPS"}.get(qtype, str(qtype))
                names.append(f"{name.rstrip('.')} {tname}")
            nxt = getattr(q, "payload", None)
            q = nxt if (nxt is not None and nxt.__class__.__name__ == "DNSQR") else None
        if int(dns.qr) == 0:
            return "Standard query " + (", ".join(names) if names else "")
        answers = []
        an = dns.an
        guard = 0
        while an is not None and guard < 8:
            guard += 1
            rname = getattr(an, "rrname", b"")
            if isinstance(rname, bytes):
                rname = rname.decode("utf-8", "ignore")
            rdata = getattr(an, "rdata", "")
            answers.append(f"{str(rname).rstrip('.')} -> {rdata}")
            nxt = getattr(an, "payload", None)
            an = nxt if (nxt is not None and nxt.__class__.__name__ == "DNSRR") else None
        return "Standard query response " + ("; ".join(answers) if answers else "")
    except Exception:
        return "DNS"


def _dhcp_summary(pkt: Any) -> str:
    try:
        bootp = pkt["BOOTP"]
        opts = {}
        if pkt.haslayer("DHCP"):
            for opt in pkt["DHCP"].options:
                if isinstance(opt, tuple) and len(opt) == 2:
                    opts[opt[0]] = opt[1]
        kind = {1: "Discover", 2: "Offer", 3: "Request", 4: "Decline", 5: "ACK",
                6: "NAK", 7: "Release", 8: "Inform"}.get(int(opts.get("message-type", 0)), "?")
        host = opts.get("hostname", b"")
        if isinstance(host, bytes):
            host = host.decode("latin-1", "replace")
        return f"DHCP {kind} xid=0x{int(bootp.xid):08x} client={bootp.chaddr[:6].hex(':')} {host}".strip()
    except Exception:
        return "DHCP"


# --------------------------------------------------------------------------- #
# main entry
# --------------------------------------------------------------------------- #
def dissect(pkt: Any, index: int = 0, ts: float | None = None, full: bool = True) -> dict[str, Any]:
    from scapy.layers.l2 import Ether, ARP
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.inet6 import IPv6
    from scapy.packet import Raw

    import time as _t

    info: dict[str, Any] = {
        "index": index,
        "ts": ts if ts is not None else _t.time(),
        "time": util.fmt_ts(ts),
        "src": "",
        "dst": "",
        "sport": 0,
        "dport": 0,
        "proto": "OTHER",
        "length": 0,
        "summary": "",
        "layers": [],
        "raw_hex": "",
        "raw_ascii": "",
        "service": "",
        "src_mac": "",
        "dst_mac": "",
        "ttl": 0,
        "flags": "",
        "payload_head": "",
        "has_tcp": False,
        "stream_key": "",
    }

    try:
        raw = bytes(pkt)
        info["length"] = len(raw)
    except Exception:
        raw = b""

    payload = b""
    try:
        if Raw in pkt:
            payload = bytes(pkt[Raw].load)
    except Exception:
        payload = b""

    proto = "OTHER"
    summary_parts: list[str] = []

    try:
        if Ether in pkt:
            eth = pkt[Ether]
            info["src_mac"] = util.mac_norm(eth.src)
            info["dst_mac"] = util.mac_norm(eth.dst)

        if ARP in pkt:
            arp = pkt[ARP]
            proto = "ARP"
            info["src"], info["dst"] = str(arp.psrc), str(arp.pdst)
            op = int(arp.op)
            if op == 1:
                info["summary"] = f"Who has {arp.pdst}? Tell {arp.psrc}"
            elif op == 2:
                info["summary"] = f"{arp.psrc} is at {util.mac_norm(arp.hwsrc)}"
            else:
                info["summary"] = f"ARP op={op} {arp.psrc} -> {arp.pdst}"
        elif IP in pkt:
            ip = pkt[IP]
            info["src"], info["dst"] = str(ip.src), str(ip.dst)
            info["ttl"] = int(getattr(ip, "ttl", 0) or 0)
        elif IPv6 in pkt:
            ip6 = pkt[IPv6]
            info["src"], info["dst"] = str(ip6.src), str(ip6.dst)
            info["ttl"] = int(getattr(ip6, "hlim", 0) or 0)
            proto = "IPv6"

        if TCP in pkt:
            tcp = pkt[TCP]
            info["has_tcp"] = True
            info["sport"], info["dport"] = int(tcp.sport), int(tcp.dport)
            info["flags"] = _decode_tcp_flags(tcp.flags)
            info["service"] = service_for_port(info["sport"]) or service_for_port(info["dport"])
            info["stream_key"] = f"{info['src']}:{info['sport']}-{info['dst']}:{info['dport']}"
            guess = classify_payload(payload, info["sport"], info["dport"])
            proto = guess or "TCP"
            if proto == "HTTP":
                summary_parts.append(_http_summary(payload) or "HTTP")
            elif proto == "TLS":
                summary_parts.append(_tls_summary(payload))
            else:
                svc = info["service"]
                summary_parts.append(f"{info['sport']} -> {info['dport']} [{info['flags']}]"
                                    + (f" {svc}" if svc else "")
                                    + f" Len={len(payload)}")
        elif UDP in pkt:
            udp = pkt[UDP]
            info["sport"], info["dport"] = int(udp.sport), int(udp.dport)
            info["service"] = service_for_port(info["sport"]) or service_for_port(info["dport"])
            info["stream_key"] = f"{info['src']}:{info['sport']}-{info['dst']}:{info['dport']}udp"
            if pkt.haslayer("DNS"):
                proto = "MDNS" if info["dport"] in (5353, 5355) else "DNS"
                summary_parts.append(_dns_summary(pkt))
            elif pkt.haslayer("BOOTP"):
                proto = "DHCP"
                summary_parts.append(_dhcp_summary(pkt))
            elif pkt.haslayer("NTP"):
                proto = "NTP"
                try:
                    summary_parts.append(f"NTP v{int(pkt['NTP'].version)} mode={int(pkt['NTP'].mode)}")
                except Exception:
                    summary_parts.append("NTP")
            elif info["dport"] in (1900,):
                proto = "SSDP"
                summary_parts.append(payload[:80].decode("latin-1", "replace").split("\r\n")[0] or "SSDP")
            elif info["dport"] in (137, 138):
                proto = "NBNS"
                summary_parts.append("NetBIOS")
            elif info["dport"] == 5353:
                proto = "MDNS"
                summary_parts.append("mDNS")
            elif info["dport"] in (443,):
                proto = "QUIC"
                summary_parts.append(f"QUIC Len={len(payload)}")
            else:
                summary_parts.append(f"{info['sport']} -> {info['dport']} Len={len(payload)}")
        elif ICMP in pkt:
            icmp = pkt[ICMP]
            proto = "ICMP"
            t = int(icmp.type)
            label = {0: "Echo reply", 3: "Destination unreachable", 5: "Redirect",
                     8: "Echo request", 11: "Time exceeded"}.get(t, f"type {t}")
            summary_parts.append(f"{label} id={int(getattr(icmp, 'id', 0))}")
        elif proto == "IPv6":
            summary_parts.append("IPv6")
        elif proto == "OTHER" and ARP not in pkt:
            summary_parts.append(pkt.summary() if hasattr(pkt, "summary") else "frame")

    except Exception as exc:  # never let dissection kill capture
        summary_parts.append(f"dissection error: {exc}")

    info["proto"] = proto

    if payload:
        head = payload[:96]
        info["payload_head"] = head.decode("latin-1", "replace").replace("\r", ".").replace("\n", ".")

    base = " ".join(p for p in summary_parts if p).strip()
    if not base:
        base = pkt.summary() if hasattr(pkt, "summary") else "frame"
    info["summary"] = base

    if not full:
        return info

    # layer tree
    layers: list[dict[str, Any]] = []
    try:
        for layer in pkt.layers():
            try:
                inst = pkt[layer]
            except Exception:
                continue
            lname = getattr(layer, "__name__", str(layer))
            fields = _layer_fields(inst) if inst is not None else []
            layers.append({"name": lname, "fields": fields})
    except Exception:
        pass

    if payload:
        layers.append({"name": "Data", "fields": [("length", len(payload))]})
        info["payload_hex"] = payload[:4096].hex()

    info["layers"] = layers

    limit = min(len(raw), MAX_RAW)
    info["raw_hex"] = raw[:limit].hex()
    info["raw_ascii"] = "".join(chr(b) if 32 <= b < 127 else "." for b in raw[:limit])

    return info


# --------------------------------------------------------------------------- #
# display filter
# --------------------------------------------------------------------------- #
class Filter:
    """Tiny expression evaluator for the capture list.

    Supported forms (all case-insensitive, ANDed by whitespace):
        http, dns, tcp, udp, arp, tls, icmp
        ip.addr==10.0.0.5     ip.src==10.0.0.5     ip.dst==10.0.0.5
        tcp.port==80          udp.port==53         port==443
        proto==TCP            len>1000             contains:password
    """

    def __init__(self, expr: str = ""):
        self.expr = (expr or "").strip()
        self.terms = [t for t in re.split(r"\s+and\s+|\s+", self.expr, flags=re.I) if t]
        self.valid = True

    def match(self, info: dict[str, Any]) -> bool:
        if not self.terms:
            return True
        for term in self.terms:
            if not self._term(term, info):
                return False
        return True

    def _term(self, term: str, info: dict[str, Any]) -> bool:
        t = term.strip().lower()
        if not t:
            return True
        if t in ("and", "&&"):
            return True
        if t in ("or", "||"):
            return True

        m = re.match(r"^(ip|tcp|udp)\.(addr|src|dst|port)\s*(==|!=|>|<|>=|<=)\s*(\S+)$", t)
        if m:
            kind, field, op, val = m.groups()
            if field in ("addr", "src", "dst"):
                if kind == "ip":
                    actual = {"addr": info.get("src"), "src": info.get("src"), "dst": info.get("dst")}[field]
                    if field == "addr":
                        return _cmp_eq(actual == val or info.get("dst") == val or info.get("src") == val, op)
                    return _cmp_eq(actual == val, op)
                return False
            port = int(info.get("sport") or 0) if field == "port" else 0
            try:
                target = int(val)
            except ValueError:
                return False
            if kind == "tcp" and not info.get("has_tcp"):
                return False
            hit = port == target or int(info.get("dport") or 0) == target
            return _cmp_eq(hit, op)

        m = re.match(r"^port\s*(==|!=|>|<|>=|<=)\s*(\d+)$", t)
        if m:
            op, val = m.group(1), int(m.group(2))
            hit = int(info.get("sport") or 0) == val or int(info.get("dport") or 0) == val
            return _cmp_eq(hit, op)

        m = re.match(r"^(len|length)\s*(==|!=|>|<|>=|<=)\s*(\d+)$", t)
        if m:
            op, val = m.group(1), int(m.group(3))
            actual = int(info.get("length") or 0)
            return _num_cmp(actual, op, val)

        m = re.match(r"^proto\s*(==|!=)\s*(\w+)$", t)
        if m:
            return _cmp_eq(str(info.get("proto", "")).lower() == m.group(2), m.group(1))

        if t.startswith("contains:"):
            needle = t.split(":", 1)[1]
            blob = (str(info.get("summary", "")) + " " + str(info.get("payload_head", ""))).lower()
            return needle in blob

        # bare protocol / keyword match
        if t in ("tcp", "udp", "arp", "icmp", "dns", "http", "tls", "dhcp", "mdns",
                 "llmnr", "nbns", "ssdp", "quic", "ipv6", "smb", "ftp", "smtp"):
            return str(info.get("proto", "")).lower() == t

        return True


def _cmp_eq(hit: bool, op: str) -> bool:
    return hit if op == "==" else (not hit if op == "!=" else hit)


def _num_cmp(actual: int, op: str, target: int) -> bool:
    return {
        "==": actual == target, "!=": actual != target,
        ">": actual > target, "<": actual < target,
        ">=": actual >= target, "<=": actual <= target,
    }.get(op, True)
