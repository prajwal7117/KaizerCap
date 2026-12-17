"""Live web-activity observer.

This is the "what is everyone looking at" layer. It watches the forwarded
traffic and turns it into one row per destination:

* cleartext HTTP  -> full URL, method, status, content type, page title
* HTTPS / TLS     -> server name (SNI) from the ClientHello
* DNS             -> looked-up domain

The observer is intentionally read-only: it never changes a packet. Every
session is a plain dict so the GUI can render it without touching scapy.
"""

from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field, asdict
from typing import Any

from .. import util

MAX_SESSIONS = 4000
_STATIC_EXT = (
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg",
    ".webp", ".woff", ".woff2", ".ttf", ".eot", ".map", ".mp4", ".webm",
    ".mp3", ".wav", ".avi", ".mov", ".pdf", ".zip", ".gz", ".7z", ".rar",
)
_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"PATCH ", b"DELETE ", b"HEAD ", b"OPTIONS ")


def interesting_dns(name: str, qtype: int) -> bool:
    """Reverse lookups and service discovery are protocol noise, not browsing.

    PTR records, ``.arpa`` names, mDNS-local domains and ``_service._tcp``
    labels are dropped from the web-activity view (they still reach the DNS
    view, which is the right place for them).
    """
    low = (name or "").strip().lower().rstrip(".")
    if not low or qtype == 12:
        return False
    if low.endswith(".arpa") or low.endswith(".local"):
        return False
    if low.startswith("_"):
        return False
    if qtype not in (1, 28, 65):
        return False
    return True


@dataclass
class WebSession:
    key: str
    client: str
    server: str = ""
    host: str = ""
    path: str = "/"
    method: str = ""
    proto: str = "HTTP"          # HTTP | HTTPS | DNS
    user_agent: str = ""
    content_type: str = ""
    status: int = 0
    title: str = ""
    ts: float = field(default_factory=time.time)
    last: float = field(default_factory=time.time)
    hits: int = 1
    nbytes: int = 0

    @property
    def url(self) -> str:
        if self.proto == "DNS":
            return self.host
        scheme = "https" if self.proto == "HTTPS" else "http"
        host = self.host or self.server
        if not host:
            return ""
        if self.path.startswith(("http://", "https://")):
            return self.path
        return f"{scheme}://{host}{self.path if self.path.startswith('/') else '/' + self.path}"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["url"] = self.url
        d["time"] = util.fmt_ts(self.last)
        d["first"] = util.fmt_ts(self.ts)
        d["ago"] = round(max(0.0, time.time() - self.last), 1)
        return d


# --------------------------------------------------------------------------- #
# parsers
# --------------------------------------------------------------------------- #
def parse_http_request(payload: bytes) -> dict[str, Any] | None:
    if not payload or not any(payload.startswith(m) for m in _HTTP_METHODS):
        return None
    try:
        text = payload.decode("latin-1", "replace")
        head = text.split("\r\n\r\n", 1)[0]
        lines = head.split("\r\n")
        if not lines:
            return None
        parts = lines[0].split(" ")
        if len(parts) < 2:
            return None
        method, target = parts[0].upper(), parts[1]
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, _, v = line.partition(":")
                headers[k.strip().lower()] = v.strip()
        host = headers.get("host", "")
        path = target
        if target.startswith(("http://", "https://")):
            try:
                from urllib.parse import urlsplit
                sp = urlsplit(target)
                host = host or sp.netloc
                path = sp.path + (("?" + sp.query) if sp.query else "")
            except Exception:
                pass
        if not host:
            return None
        return {
            "method": method,
            "host": host.split(":")[0].strip().lower(),
            "path": path or "/",
            "user_agent": headers.get("user-agent", "")[:240],
            "content_type": headers.get("content-type", ""),
            "referer": headers.get("referer", "")[:240],
        }
    except Exception:
        return None


def parse_http_response(payload: bytes) -> dict[str, Any] | None:
    if not payload.startswith(b"HTTP/"):
        return None
    try:
        idx = payload.find(b"\r\n\r\n")
        if idx < 0:
            return None
        head = payload[:idx].decode("latin-1", "replace")
        body = payload[idx + 4:]
        lines = head.split("\r\n")
        status = 0
        try:
            status = int(lines[0].split(" ")[1])
        except (IndexError, ValueError):
            pass
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, _, v = line.partition(":")
                headers[k.strip().lower()] = v.strip()
        ctype = headers.get("content-type", "")
        title = ""
        if "text/html" in ctype.lower() or "<title" in body[:4096].lower():
            m = re.search(rb"<title[^>]*>(.*?)</title>", body[:8192], re.I | re.S)
            if m:
                title = m.group(1).decode("utf-8", "replace")
                title = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", title)).strip()[:140]
        return {"status": status, "content_type": ctype[:120], "title": title,
                "server": headers.get("server", "")[:120]}
    except Exception:
        return None


def parse_tls_sni(payload: bytes) -> str:
    """Extract the SNI from a TLS ClientHello without a TLS library."""
    try:
        if len(payload) < 6 or payload[0] != 0x16:
            return ""
        # record(5) + handshake type(1) + length(3) + version(2) + random(32)
        idx = 5 + 4 + 2 + 32
        if idx >= len(payload):
            return ""
        sid_len = payload[idx]
        idx += 1 + sid_len
        if idx + 2 > len(payload):
            return ""
        cs_len = int.from_bytes(payload[idx:idx + 2], "big")
        idx += 2 + cs_len
        if idx >= len(payload):
            return ""
        comp_len = payload[idx]
        idx += 1 + comp_len
        if idx + 2 > len(payload):
            return ""
        ext_total = int.from_bytes(payload[idx:idx + 2], "big")
        idx += 2
        end = min(len(payload), idx + ext_total)
        while idx + 4 <= end:
            etype = int.from_bytes(payload[idx:idx + 2], "big")
            elen = int.from_bytes(payload[idx + 2:idx + 4], "big")
            idx += 4
            if etype == 0 and idx + elen <= len(payload) and elen >= 5:
                name_len = int.from_bytes(payload[idx + 3:idx + 5], "big")
                name = payload[idx + 5:idx + 5 + name_len].decode("latin-1", "replace")
                return name.rstrip(".")
            idx += elen
    except Exception:
        return ""
    return ""


def _is_static(path: str) -> bool:
    low = path.lower().split("?", 1)[0]
    return any(low.endswith(ext) for ext in _STATIC_EXT)


def _dns_questions(dns: Any) -> list[Any]:
    """Return the question records from scapy's list-like ``DNS.qd`` field."""
    qd = getattr(dns, "qd", None)
    if qd is None:
        return []
    items = getattr(qd, "_list", None)
    if items is None:
        items = qd if isinstance(qd, (list, tuple)) else [qd]
    return [q for q in items if q is not None]


# --------------------------------------------------------------------------- #
# observer
# --------------------------------------------------------------------------- #
class WebObserver:
    def __init__(self, bus: Any | None = None, max_keep: int = MAX_SESSIONS,
                 keep_assets: bool = False):
        self.bus = bus
        self.max_keep = max_keep
        self.keep_assets = keep_assets
        self._sessions: dict[str, WebSession] = {}
        self._stream: dict[tuple, str] = {}
        self._lock = threading.RLock()
        self._last_emit: dict[str, float] = {}
        self._counts: dict[str, int] = {}

    # -- ingestion -------------------------------------------------------- #
    def feed(self, pkt: Any) -> list[WebSession]:
        try:
            from scapy.layers.inet import IP, TCP, UDP
            from scapy.layers.inet6 import IPv6
            from scapy.packet import Raw
        except Exception:
            return []

        created: list[WebSession] = []
        try:
            if IP in pkt:
                src, dst = str(pkt[IP].src), str(pkt[IP].dst)
            elif IPv6 in pkt:
                src, dst = str(pkt[IPv6].src), str(pkt[IPv6].dst)
            else:
                return []
            if not (util.is_valid_ipv4(src) or util.is_valid_ipv6(src)):
                return []
            if not (util.is_valid_ipv4(dst) or util.is_valid_ipv6(dst)):
                return []
            if src.startswith(("224.", "239.", "255.")) or src.lower().startswith("ff"):
                return []
            if dst.startswith(("224.", "239.", "255.")) or dst.lower().startswith("ff"):
                return []

            if UDP in pkt and (int(pkt[UDP].sport) == 53 or int(pkt[UDP].dport) == 53):
                self._observe_dns(pkt, src, dst, created)

            if TCP in pkt:
                tcp = pkt[TCP]
                sport, dport = int(tcp.sport), int(tcp.dport)
                payload = bytes(pkt[Raw].load) if Raw in pkt else b""
                if not payload:
                    return created
                if payload.startswith(b"HTTP/") or 80 in (sport, dport) or 8080 in (sport, dport):
                    self._observe_http(payload, src, sport, dst, dport, created)
                if payload[:1] == b"\x16" and len(payload) > 43:
                    self._observe_tls(payload, src, dst, dport, created)
        except Exception:
            return created
        return created

    def _observe_dns(self, pkt: Any, src: str, dst: str, created: list[WebSession]) -> None:
        try:
            dns = pkt["DNS"]
            if int(dns.qr) != 0:
                return
            nbytes = len(bytes(pkt))
            for q in _dns_questions(dns):
                name = getattr(q, "qname", b"")
                if isinstance(name, bytes):
                    name = name.decode("utf-8", "ignore")
                name = str(name).rstrip(".")
                if not name:
                    continue
                qtype = int(getattr(q, "qtype", 1) or 1)
                if not interesting_dns(name, qtype):
                    continue
                label = {1: "A", 28: "AAAA", 5: "CNAME", 15: "MX", 16: "TXT",
                         12: "PTR", 33: "SRV", 65: "HTTPS"}.get(qtype, str(qtype))
                self._touch(
                    key=f"DNS|{src}|{name}",
                    client=src, server=dst, host=name, path="", method=label,
                    proto="DNS", nbytes=nbytes, created=created,
                )
        except Exception:
            return

    def _observe_http(self, payload: bytes, src: str, sport: int, dst: str,
                      dport: int, created: list[WebSession]) -> None:
        req = parse_http_request(payload)
        if req:
            if not self.keep_assets and _is_static(req["path"]):
                return
            key = f"HTTP|{src}|{req['host']}|{req['path']}"
            sess = self._touch(
                key=key, client=src, server=dst, host=req["host"], path=req["path"],
                method=req["method"], proto="HTTP", nbytes=len(payload), created=created,
                user_agent=req["user_agent"],
            )
            with self._lock:
                self._stream[(src, sport, dst, dport)] = key
                self._stream[(dst, dport, src, sport)] = key
            return

        resp = parse_http_response(payload)
        if resp:
            with self._lock:
                key = self._stream.get((src, sport, dst, dport))
            if not key:
                return
            with self._lock:
                sess = self._sessions.get(key)
                if not sess:
                    return
                sess.status = resp["status"] or sess.status
                sess.content_type = resp["content_type"] or sess.content_type
                sess.title = resp["title"] or sess.title
                sess.last = time.time()
                sess.nbytes += len(payload)
            self._emit(sess, force=True)

    def _observe_tls(self, payload: bytes, src: str, dst: str, dport: int,
                     created: list[WebSession]) -> None:
        if dport != 443 and dport != 8443 and dport != 4433:
            return
        sni = parse_tls_sni(payload)
        if not sni:
            return
        key = f"HTTPS|{src}|{sni}|"
        self._touch(
            key=key, client=src, server=dst, host=sni, path="", method="TLS",
            proto="HTTPS", nbytes=len(payload), created=created,
        )

    # -- session bookkeeping --------------------------------------------- #
    def note_request(self, *, client: str, host: str, path: str = "/",
                     method: str = "GET", proto: str = "HTTPS",
                     user_agent: str = "") -> WebSession | None:
        """Record a decrypted request seen by the TLS/HTTP redirect proxy."""
        host = (host or "").strip().lower().rstrip(".")
        if not host:
            return None
        path = path or "/"
        if not self.keep_assets and _is_static(path):
            return None
        key = f"{proto}|{client}|{host}|{path}"
        created: list[WebSession] = []
        return self._touch(
            key=key, client=client, server=host, host=host, path=path,
            method=(method or "GET").upper(), proto=proto, nbytes=0,
            created=created, user_agent=user_agent,
        )

    def _touch(self, *, key: str, client: str, server: str, host: str, path: str,
               method: str, proto: str, nbytes: int,
               created: list[WebSession], user_agent: str = "") -> WebSession:
        now = time.time()
        with self._lock:
            sess = self._sessions.get(key)
            new = False
            if sess is None:
                sess = WebSession(key=key, client=client, server=server, host=host,
                                  path=path, method=method, proto=proto,
                                  nbytes=nbytes, user_agent=user_agent)
                self._sessions[key] = sess
                new = True
                self._counts[proto] = self._counts.get(proto, 0) + 1
                if len(self._sessions) > self.max_keep:
                    oldest = sorted(self._sessions.values(), key=lambda s: s.last)[: self.max_keep // 10 or 1]
                    for old in oldest:
                        self._sessions.pop(old.key, None)
                        self._last_emit.pop(old.key, None)
            else:
                sess.last = now
                sess.hits += 1
                sess.nbytes += nbytes
                if user_agent and not sess.user_agent:
                    sess.user_agent = user_agent
        if new:
            created.append(sess)
            self._emit(sess, force=True)
        else:
            self._emit(sess, force=False)
        return sess

    def _emit(self, sess: WebSession, force: bool = False) -> None:
        if not self.bus:
            return
        now = time.time()
        last = self._last_emit.get(sess.key, 0.0)
        if not force and now - last < 2.0:
            return
        self._last_emit[sess.key] = now
        try:
            self.bus.emit("web", sess.to_dict())
        except Exception:
            pass

    # -- reading ---------------------------------------------------------- #
    def snapshot(self) -> list[dict[str, Any]]:
        with self._lock:
            return [s.to_dict() for s in sorted(self._sessions.values(),
                                                key=lambda s: s.last, reverse=True)]

    def for_host(self, ip: str) -> list[dict[str, Any]]:
        with self._lock:
            return [s.to_dict() for s in self._sessions.values() if s.client == ip]

    def host_counts(self) -> dict[str, int]:
        with self._lock:
            out: dict[str, int] = {}
            for s in self._sessions.values():
                out[s.client] = out.get(s.client, 0) + 1
            return out

    def counts(self) -> dict[str, int]:
        with self._lock:
            return dict(self._counts)

    def count(self) -> int:
        with self._lock:
            return len(self._sessions)

    def clear(self) -> None:
        with self._lock:
            self._sessions.clear()
            self._stream.clear()
            self._last_emit.clear()
            self._counts.clear()
