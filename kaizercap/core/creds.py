"""Credential and secret extraction from cleartext protocols.

Rules are intentionally narrow: a false positive in a credential list is worse
than a miss, because it makes the operator chase a password that does not exist.
Each extractor returns zero or more :class:`Credential` records with a
confidence label.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import threading
import time
from dataclasses import dataclass, field, asdict
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlparse

from .. import util


@dataclass
class Credential:
    proto: str
    src: str
    dst: str
    username: str = ""
    password: str = ""
    extra: str = ""
    raw: str = ""
    confidence: str = "high"   # high | medium | low
    ts: float = field(default_factory=time.time)

    @property
    def key(self) -> str:
        blob = f"{self.proto}|{self.src}|{self.dst}|{self.username}|{self.password}|{self.extra}"
        return hashlib.sha1(blob.encode("utf-8", "replace")).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["time"] = util.fmt_ts(self.ts)
        return d


# --------------------------------------------------------------------------- #
# extractors
# --------------------------------------------------------------------------- #
_USER_FIELDS = re.compile(
    r"(?:^|&)(user(?:name)?|login|email|e-mail|account|uname|usr|log)=([^&]*)", re.I)
_PASS_FIELDS = re.compile(
    r"(?:^|&)(pass(?:word|wd)?|pwd|passcode|secret|passphrase)=([^&]*)", re.I)


def _kv(body: str) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        for k, v in parse_qsl(body, keep_blank_values=True):
            if k and k not in out:
                out[k] = v
    except Exception:
        pass
    return out


def _find_first(d: dict[str, str], names: tuple[str, ...]) -> str:
    lowered = {k.lower(): v for k, v in d.items()}
    for n in names:
        if n in lowered:
            return lowered[n]
    for k, v in lowered.items():
        if any(n in k for n in names):
            return v
    return ""


def extract_http(payload: bytes, src: str, dst: str) -> list[Credential]:
    out: list[Credential] = []
    if not payload:
        return out
    text = payload.decode("latin-1", "replace")
    head, _, body = text.partition("\r\n\r\n")
    lines = head.split("\r\n")
    if not lines:
        return out
    request_line = lines[0]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, _, v = line.partition(":")
            headers[k.strip().lower()] = v.strip()

    auth = headers.get("authorization", "")
    if auth.lower().startswith("basic "):
        token = auth.split(None, 1)[1].strip()
        try:
            decoded = base64.b64decode(token + "=" * (-len(token) % 4)).decode("utf-8", "replace")
            user, _, pw = decoded.partition(":")
            out.append(Credential("HTTP Basic", src, dst, user, pw, raw=request_line,
                                  confidence="high"))
        except (binascii.Error, ValueError):
            pass
    elif auth.lower().startswith("bearer "):
        token = auth.split(None, 1)[1].strip()
        out.append(Credential("HTTP Bearer", src, dst, extra=token[:200],
                              raw=request_line, confidence="medium"))
        if token.count(".") == 2:
            try:
                payload_b64 = token.split(".")[1]
                payload_b64 += "=" * (-len(payload_b64) % 4)
                import json
                claims = json.loads(base64.urlsafe_b64decode(payload_b64))
                user = claims.get("sub") or claims.get("email") or claims.get("username") or ""
                if user:
                    out.append(Credential("JWT", src, dst, username=str(user),
                                          extra=str(claims)[:200], raw=request_line,
                                          confidence="medium"))
            except Exception:
                pass

    cookie = headers.get("cookie", "")
    if cookie:
        for name in ("session", "sessionid", "auth", "token", "jwt", "sid", "phpsessid"):
            m = re.search(rf"(?:^|;\s*){name}=([^;]+)", cookie, re.I)
            if m:
                out.append(Credential("HTTP Cookie", src, dst, extra=f"{name}={m.group(1)[:160]}",
                                      raw=request_line, confidence="low"))
                break

    # form / query credentials
    candidate_blobs: list[str] = []
    if "?" in request_line:
        candidate_blobs.append(request_line.split("?", 1)[1])
    if body and ("=" in body):
        candidate_blobs.append(body)
    for blob in candidate_blobs:
        data = _kv(blob)
        user = _find_first(data, ("username", "user", "login", "email", "uname"))
        pw = _find_first(data, ("password", "passwd", "pwd", "pass", "secret"))
        if pw or (user and len(data) <= 12 and "login" in request_line.lower()):
            out.append(Credential("HTTP Form", src, dst, user, pw,
                                  extra=request_line.split(" ")[0] if request_line else "",
                                  raw=blob[:200], confidence="high" if pw else "medium"))

    # tokens in headers
    for hname in ("x-api-key", "x-auth-token", "api-key", "x-access-token", "x-csrf-token"):
        if hname in headers:
            out.append(Credential("HTTP Token", src, dst, extra=f"{hname}={headers[hname][:160]}",
                                  raw=request_line, confidence="medium"))

    return out


def extract_ftp(payload: bytes, src: str, dst: str) -> list[Credential]:
    out: list[Credential] = []
    text = payload.decode("latin-1", "replace")
    for line in text.splitlines():
        u = re.match(r"^\s*USER\s+(\S+)", line, re.I)
        p = re.match(r"^\s*PASS\s+(\S+)", line, re.I)
        if u:
            out.append(Credential("FTP", src, dst, username=u.group(1), raw=line[:120]))
        if p:
            out.append(Credential("FTP", src, dst, password=p.group(1), raw=line[:120]))
    return out


def extract_pop3(payload: bytes, src: str, dst: str) -> list[Credential]:
    out: list[Credential] = []
    text = payload.decode("latin-1", "replace")
    for line in text.splitlines():
        u = re.match(r"^\s*USER\s+(\S+)", line, re.I)
        p = re.match(r"^\s*PASS\s+(\S+)", line, re.I)
        if u:
            out.append(Credential("POP3", src, dst, username=u.group(1), raw=line[:120]))
        if p:
            out.append(Credential("POP3", src, dst, password=p.group(1), raw=line[:120]))
    return out


def extract_imap(payload: bytes, src: str, dst: str) -> list[Credential]:
    out: list[Credential] = []
    text = payload.decode("latin-1", "replace")
    for line in text.splitlines():
        m = re.match(r"^\S+\s+LOGIN\s+(\S+)\s+(\S+)", line, re.I)
        if m:
            out.append(Credential("IMAP", src, dst, m.group(1), m.group(2).strip('"'),
                                  raw=line[:160]))
        m = re.match(r"^\S+\s+AUTHENTICATE\s+PLAIN\s+(\S+)", line, re.I)
        if m:
            cred = _decode_sasl_plain(m.group(1), src, dst, "IMAP")
            if cred:
                out.append(cred)
    return out


def extract_smtp(payload: bytes, src: str, dst: str) -> list[Credential]:
    out: list[Credential] = []
    text = payload.decode("latin-1", "replace")
    for line in text.splitlines():
        m = re.match(r"^\s*AUTH\s+LOGIN\s+(\S+)", line, re.I)
        if m:
            try:
                user = base64.b64decode(m.group(1) + "=" * (-len(m.group(1)) % 4)).decode("utf-8", "replace")
                out.append(Credential("SMTP", src, dst, username=user, raw=line[:120]))
            except Exception:
                pass
        m = re.match(r"^\s*AUTH\s+PLAIN\s+(\S+)", line, re.I)
        if m:
            cred = _decode_sasl_plain(m.group(1), src, dst, "SMTP")
            if cred:
                out.append(cred)
    return out


def _decode_sasl_plain(token: str, src: str, dst: str, proto: str) -> Credential | None:
    try:
        decoded = base64.b64decode(token + "=" * (-len(token) % 4)).decode("utf-8", "replace")
    except Exception:
        return None
    parts = decoded.split("\x00")
    if len(parts) >= 3 and parts[1]:
        return Credential(proto, src, dst, parts[1], parts[2], raw="AUTH PLAIN")
    if len(parts) >= 2 and parts[0]:
        return Credential(proto, src, dst, parts[0], parts[-1], raw="AUTH PLAIN")
    return None


def extract_telnet(payload: bytes, src: str, dst: str) -> list[Credential]:
    text = payload.decode("latin-1", "replace")
    m = re.search(r"(?:login|username|user)\s*[:>]\s*(\S+)", text, re.I)
    if m:
        return [Credential("Telnet", src, dst, username=m.group(1), raw=text[:120],
                           confidence="medium")]
    return []


def extract_irc(payload: bytes, src: str, dst: str) -> list[Credential]:
    text = payload.decode("latin-1", "replace")
    out: list[Credential] = []
    for line in text.splitlines():
        m = re.match(r"^\s*PASS\s+(\S+)", line, re.I)
        if m:
            out.append(Credential("IRC", src, dst, password=m.group(1), raw=line[:120]))
        m = re.match(r"^\s*NICK\s+(\S+)", line, re.I)
        if m:
            out.append(Credential("IRC", src, dst, username=m.group(1), raw=line[:120],
                                  confidence="low"))
    return out


def extract_snmp(payload: bytes, src: str, dst: str) -> list[Credential]:
    # very rough: community strings are usually ASCII in the first 64 bytes
    m = re.search(rb"(public|private|community|admin|cisco|snmp)", payload[:96], re.I)
    if m:
        return [Credential("SNMP", src, dst, extra=f"community={m.group(1).decode('latin-1')}",
                           confidence="medium")]
    return []


def extract_ntlm(payload: bytes, src: str, dst: str) -> list[Credential]:
    if b"NTLMSSP" not in payload:
        return []
    idx = payload.find(b"NTLMSSP")
    kind = 0
    try:
        kind = int.from_bytes(payload[idx + 8:idx + 12], "little")
    except Exception:
        pass
    label = {1: "NEGOTIATE", 2: "CHALLENGE", 3: "AUTH"}.get(kind, str(kind))
    return [Credential("NTLM", src, dst, extra=f"NTLMSSP {label}",
                       confidence="low")]


def extract_digest(payload: bytes, src: str, dst: str) -> list[Credential]:
    text = payload.decode("latin-1", "replace")
    m = re.search(r"Authorization:\s*Digest\s+(.+)", text, re.I)
    if not m:
        return []
    blob = m.group(1)
    user = re.search(r'username="([^"]+)"', blob)
    return [Credential("HTTP Digest", src, dst, username=user.group(1) if user else "",
                       extra=blob[:180], confidence="medium")]


# --------------------------------------------------------------------------- #
# harvester
# --------------------------------------------------------------------------- #
class CredHarvester:
    def __init__(self, bus: Any | None = None, max_keep: int = 5000):
        self.bus = bus
        self.max_keep = max_keep
        self._creds: list[Credential] = []
        self._seen = util.DedupeSet(maxsize=max_keep * 2)
        self._lock = threading.RLock()
        self._counts: dict[str, int] = {}

    def feed(self, pkt: Any) -> list[Credential]:
        try:
            from scapy.layers.inet import TCP, IP
            from scapy.layers.inet6 import IPv6
            from scapy.packet import Raw
        except Exception:
            return []
        if TCP not in pkt or Raw not in pkt:
            return []
        if IP in pkt:
            src, dst = str(pkt[IP].src), str(pkt[IP].dst)
        elif IPv6 in pkt:
            src, dst = str(pkt[IPv6].src), str(pkt[IPv6].dst)
        else:
            return []
        try:
            payload = bytes(pkt[Raw].load)
        except Exception:
            return []
        if len(payload) < 4:
            return []
        sport, dport = int(pkt[TCP].sport), int(pkt[TCP].dport)

        found: list[Credential] = []
        head = payload[:8]
        is_http = (head.startswith(b"HTTP/") or any(head.startswith(m) for m in
                   (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"DELETE ")))
        if is_http or 80 in (sport, dport) or 8080 in (sport, dport) or 8000 in (sport, dport):
            found += extract_http(payload, src, dst)
            found += extract_digest(payload, src, dst)
        if 21 in (sport, dport):
            found += extract_ftp(payload, src, dst)
        if 110 in (sport, dport):
            found += extract_pop3(payload, src, dst)
        if 143 in (sport, dport):
            found += extract_imap(payload, src, dst)
        if 25 in (sport, dport) or 587 in (sport, dport):
            found += extract_smtp(payload, src, dst)
        if 23 in (sport, dport):
            found += extract_telnet(payload, src, dst)
        if 6667 in (sport, dport):
            found += extract_irc(payload, src, dst)
        if 161 in (sport, dport):
            found += extract_snmp(payload, src, dst)
        if 445 in (sport, dport) or 139 in (sport, dport):
            found += extract_ntlm(payload, src, dst)

        new: list[Credential] = []
        for cred in found:
            if not (cred.username or cred.password or cred.extra):
                continue
            if self._seen.seen(cred.key):
                continue
            with self._lock:
                self._creds.append(cred)
                if len(self._creds) > self.max_keep:
                    self._creds = self._creds[-self.max_keep:]
                self._counts[cred.proto] = self._counts.get(cred.proto, 0) + 1
            new.append(cred)
            if self.bus:
                self.bus.emit("cred", cred.to_dict())
        return new

    def all(self) -> list[Credential]:
        with self._lock:
            return list(self._creds)

    def counts(self) -> dict[str, int]:
        with self._lock:
            return dict(self._counts)

    def clear(self) -> None:
        with self._lock:
            self._creds.clear()
            self._counts.clear()
        self._seen.clear()

    def export_text(self) -> str:
        lines = []
        for c in self.all():
            who = "/".join(x for x in (c.username, c.password) if x) or c.extra
            lines.append(f"[{util.fmt_ts(c.ts)}] {c.proto:12s} "
                         f"{c.src:15s} -> {c.dst:15s}  {who}")
        return "\n".join(lines)
