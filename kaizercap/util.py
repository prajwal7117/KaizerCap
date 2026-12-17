"""Small helpers shared by every layer of KaizerCap.

Nothing in here imports scapy at module scope except inside functions, so the
GUI can start and show diagnostics even when Npcap is missing.
"""

from __future__ import annotations

import os
import re
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

MAC_RE = re.compile(r"^[0-9a-f]{2}([:-]?[0-9a-f]{2}){5}$", re.I)
IPV4_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}$")
CIDR_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}/\d{1,2}$")


# --------------------------------------------------------------------------- #
# formatting
# --------------------------------------------------------------------------- #
def human_bytes(n: float) -> str:
    if n is None:
        return "-"
    n = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(n) < 1024.0 or unit == "TiB":
            if unit == "B":
                return f"{int(n)} {unit}"
            return f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TiB"


def human_rate(bps: float) -> str:
    return human_bytes(bps) + "/s"


def fmt_ts(ts: float | None = None) -> str:
    t = time.time() if ts is None else ts
    return time.strftime("%H:%M:%S", time.localtime(t)) + f".{int((t % 1) * 1000):03d}"


def fmt_dt(ts: float | None = None) -> str:
    t = time.time() if ts is None else ts
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))


def fmt_duration(seconds: float) -> str:
    seconds = max(0, int(seconds))
    h, rem = divmod(seconds, 3600)
    m, s = divmod(rem, 60)
    if h:
        return f"{h}h {m:02d}m {s:02d}s"
    if m:
        return f"{m}m {s:02d}s"
    return f"{s}s"


# --------------------------------------------------------------------------- #
# network primitives
# --------------------------------------------------------------------------- #
def mac_norm(mac: str | None) -> str:
    """Normalise any MAC spelling to lower colon form."""
    if not mac:
        return ""
    raw = re.sub(r"[^0-9a-fA-F]", "", mac)
    if len(raw) != 12:
        return mac.strip().lower()
    return ":".join(raw[i:i + 2] for i in range(0, 12, 2)).lower()


def mac_clean(mac: str | None) -> str:
    return re.sub(r"[^0-9a-fA-F]", "", mac or "").lower()


def is_valid_ipv4(ip: str | None) -> bool:
    if not ip or not IPV4_RE.match(ip.strip()):
        return False
    try:
        socket.inet_aton(ip.strip())
        return True
    except OSError:
        return False


def is_valid_ipv6(ip: str | None) -> bool:
    """True when *ip* parses as an IPv6 address (zone suffixes allowed)."""
    if not ip:
        return False
    text = ip.strip().split("%", 1)[0]
    if not text or ":" not in text:
        return False
    try:
        import ipaddress
        addr = ipaddress.ip_address(text)
        return addr.version == 6 and not addr.is_multicast
    except ValueError:
        return False


def ipv6_from(addrs: tuple[str, ...] | list[str]) -> str:
    """Pick the best local IPv6 address for NDP work.

    Prefer a global unicast address over link-local, because routers advertise
    themselves with a global/ULA address while link-local is only usable on the
    local segment.
    """
    import ipaddress

    best = ""
    best_score = -1
    for raw in addrs or ():
        text = str(raw).split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            continue
        if addr.version != 6:
            continue
        if addr.is_multicast or addr.is_loopback or addr.is_unspecified:
            continue
        if addr.is_link_local:
            score = 0
        elif addr.is_private:
            score = 2
        else:
            score = 1
        if score > best_score:
            best, best_score = text, score
    return best


def is_valid_cidr(cidr: str | None) -> bool:
    if not cidr or not CIDR_RE.match(cidr.strip()):
        return False
    ip, _, bits = cidr.strip().partition("/")
    return is_valid_ipv4(ip) and 0 <= int(bits) <= 32


def ip_to_int(ip: str) -> int:
    return struct.unpack("!I", socket.inet_aton(ip))[0]


def int_to_ip(n: int) -> str:
    return socket.inet_ntoa(struct.pack("!I", n & 0xFFFFFFFF))


def mask_to_prefix(mask: str) -> int:
    n = ip_to_int(mask)
    return bin(n).count("1")


def prefix_to_mask(bits: int) -> str:
    bits = max(0, min(32, int(bits)))
    return int_to_ip((0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF)


def network_address(ip: str, mask: str) -> str:
    return int_to_ip(ip_to_int(ip) & ip_to_int(mask))


def broadcast_address(ip: str, mask: str) -> str:
    return int_to_ip(ip_to_int(ip) | (~ip_to_int(mask) & 0xFFFFFFFF))


def cidr_to_range(cidr: str) -> tuple[str, str]:
    """Return the usable host range for a CIDR block."""
    ip, _, bits = cidr.partition("/")
    bits = int(bits)
    if bits >= 31:
        return ip, ip
    net = ip_to_int(ip) & (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
    return int_to_ip(net + 1), int_to_ip(net + (1 << (32 - bits)) - 2)


def ip_in_cidr(ip: str, cidr: str) -> bool:
    """True when ``ip`` belongs to the subnet described by ``cidr``."""
    try:
        if not is_valid_cidr(cidr):
            return True
        net, _, bits = cidr.strip().partition("/")
        bits = int(bits)
        mask = (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
        return (ip_to_int(ip) & mask) == (ip_to_int(net) & mask)
    except Exception:
        return True


def is_private_ip(ip: str) -> bool:
    try:
        a, b, *_ = (int(p) for p in ip.split("."))
    except (ValueError, TypeError):
        return False
    return (
        a == 10
        or (a == 172 and 16 <= b <= 31)
        or (a == 192 and b == 168)
        or a == 127
        or (a == 169 and b == 254)
        or a == 0
    )


def is_multicast_mac(mac: str) -> bool:
    try:
        return bool(int(mac_norm(mac).split(":")[0], 16) & 1)
    except (ValueError, IndexError):
        return False


def is_broadcast_mac(mac: str) -> bool:
    return mac_norm(mac) == "ff:ff:ff:ff:ff:ff"


def is_random_mac(mac: str | None) -> bool:
    """Locally administered bit: set on randomised/privacy MACs and VMs."""
    try:
        first = int(mac_norm(mac).split(":")[0], 16)
        return bool(first & 0x02)
    except (ValueError, IndexError):
        return False


def is_unicast_ip(ip: str) -> bool:
    if not is_valid_ipv4(ip):
        return False
    try:
        return ipaddress_is_unicast(ip)
    except Exception:
        return True


def ipaddress_is_unicast(ip: str) -> bool:
    import ipaddress
    return ipaddress.ip_address(ip).is_global or ipaddress.ip_address(ip).is_private


# --------------------------------------------------------------------------- #
# platform
# --------------------------------------------------------------------------- #
def is_windows() -> bool:
    return os.name == "nt"


def is_admin() -> bool:
    if is_windows():
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except AttributeError:
        return False


def python_ok() -> bool:
    return sys.version_info >= (3, 9)


def enable_dpi_awareness() -> None:
    """Opt into real-pixel rendering on Windows.

    Without this, Tk sizes a window in virtualised 96-DPI units while Windows
    stretches the bitmap: on a 150% display only the left two-thirds of a
    1480px layout is actually on screen, which silently clips the nav
    controls. Must be called before the Tk root is created.
    """
    if not is_windows():
        return
    try:
        import ctypes
        try:
            # PROCESS_PER_MONITOR_DPI_AWARE (Windows 8.1+)
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
            return
        except Exception:
            pass
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass


def scapy_available() -> bool:
    try:
        import scapy  # noqa: F401
        return True
    except Exception:
        return False


def npcap_available() -> tuple[bool, str]:
    """Best effort probe for a packet capture driver."""
    if is_windows():
        for probe in (
            os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "Npcap", "wpcap.dll"),
            os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "wpcap.dll"),
        ):
            if os.path.exists(probe):
                return True, probe
        return False, "wpcap.dll not found - install Npcap with 'WinPcap API-compatible mode'"
    try:
        import scapy.all as s
        ifs = s.get_if_list()
        return bool(ifs), f"{len(ifs)} interfaces via libpcap"
    except Exception as exc:  # pragma: no cover - platform dependent
        return False, str(exc)


# --------------------------------------------------------------------------- #
# threading / rates
# --------------------------------------------------------------------------- #
class RateMeter:
    """Sliding-window counter used for pps and Bps readouts."""

    def __init__(self, window: float = 2.0):
        self.window = window
        self._lock = threading.Lock()
        self._samples: list[tuple[float, float, float]] = []  # (ts, packets, bytes)
        self._last_total = (0.0, 0.0)
        self.rate_pps = 0.0
        self.rate_bps = 0.0

    def update(self, packets: float, nbytes: float) -> None:
        now = time.time()
        with self._lock:
            lp, lb = self._last_total
            dp = max(0.0, packets - lp)
            db = max(0.0, nbytes - lb)
            self._last_total = (packets, nbytes)
            self._samples.append((now, dp, db))
            cutoff = now - self.window
            while self._samples and self._samples[0][0] < cutoff:
                self._samples.pop(0)
            span = max(0.25, now - self._samples[0][0]) if self._samples else self.window
            self.rate_pps = sum(s[1] for s in self._samples) / span
            self.rate_bps = sum(s[2] for s in self._samples) / span
        return None


class PacketSender:
    """Thread-safe wrapper around scapy's sendp.

    Multiple subsystems (poisoner, forwarder, DNS spoofer, scanner) all transmit
    on the same interface, so a single serialised sender prevents interleaved
    libpcap writes and gives one counter for the UI.
    """

    def __init__(self, iface: str | None = None):
        self._lock = threading.RLock()
        self.iface = iface
        self.sent_packets = 0
        self.sent_bytes = 0
        self.errors = 0
        self._native: Any = None
        self._native_iface: str | None = None
        self._native_failed = False

    def set_iface(self, iface: str | None) -> None:
        if iface != self.iface:
            self._native = None
            self._native_iface = None
            self._native_failed = False
        self.iface = iface

    def _native_sender(self) -> Any:
        """Lazily open one pcap transmit handle (no scapy serialisation)."""
        if self._native is not None and self._native_iface == self.iface:
            return self._native
        if self._native_failed or not self.iface or not is_admin():
            return None
        try:
            from .core.fastsend import NativeSender, available
            if not available():
                self._native_failed = True
                return None
            sender = NativeSender(self.iface)
            if not sender.ok:
                self._native_failed = True
                return None
            self._native = sender
            self._native_iface = self.iface
            return sender
        except Exception:
            self._native_failed = True
            return None

    def send(self, pkt: Any, count: int = 1) -> bool:
        try:
            raw = bytes(pkt)
        except Exception:
            raw = b""
        if raw:
            native = self._native_sender()
            if native is not None:
                sends = max(1, count)
                with self._lock:
                    for _ in range(sends):
                        if not native.send(raw):
                            self.errors += 1
                            return False
                    self.sent_packets += sends
                    self.sent_bytes += len(raw) * sends
                    return True
        from scapy.sendrecv import sendp  # local import keeps startup light
        with self._lock:
            try:
                size = len(bytes(pkt))
                sendp(pkt, iface=self.iface, count=count, verbose=0)
                self.sent_packets += count
                self.sent_bytes += size * count
                return True
            except Exception:
                self.errors += 1
                return False

    def send_raw(self, raw: bytes, count: int = 1) -> bool:
        native = self._native_sender()
        if native is not None:
            sends = max(1, count)
            with self._lock:
                for _ in range(sends):
                    if not native.send(raw):
                        self.errors += 1
                        return False
                self.sent_packets += sends
                self.sent_bytes += len(raw) * sends
                return True
        from scapy.sendrecv import sendp
        with self._lock:
            try:
                sendp(raw, iface=self.iface, count=count, verbose=0)
                self.sent_packets += count
                self.sent_bytes += len(raw) * count
                return True
            except Exception:
                self.errors += 1
                return False


class RepeatingThread(threading.Thread):
    """Base class for daemon workers with a cooperative stop flag."""

    def __init__(self, name: str, interval: float = 1.0):
        super().__init__(name=name, daemon=True)
        self.interval = interval
        self._stop = threading.Event()

    def stop(self) -> None:
        self._stop.set()

    def stopping(self) -> bool:
        return self._stop.is_set()

    def sleep(self, seconds: float | None = None) -> bool:
        """Sleep, returning False early when a stop was requested."""
        return not self._stop.wait(self.interval if seconds is None else seconds)

    def run(self) -> None:  # pragma: no cover - overridden
        raise NotImplementedError


# --------------------------------------------------------------------------- #
# misc
# --------------------------------------------------------------------------- #
class DedupeSet:
    """Bounded set for suppressing repeated log/credential entries."""

    def __init__(self, maxsize: int = 20000):
        self.maxsize = maxsize
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def seen(self, key: str) -> bool:
        now = time.time()
        with self._lock:
            if key in self._seen:
                self._seen[key] = now
                return True
            self._seen[key] = now
            if len(self._seen) > self.maxsize:
                for k, _ in sorted(self._seen.items(), key=lambda kv: kv[1])[: self.maxsize // 4]:
                    self._seen.pop(k, None)
            return False

    def clear(self) -> None:
        with self._lock:
            self._seen.clear()


class RingBuffer:
    """Fixed-size deque-ish buffer for captured packets."""

    def __init__(self, size: int = 20000):
        from collections import deque
        self._buf = deque(maxlen=size)
        self._lock = threading.Lock()
        self.size = size

    def append(self, item: Any) -> None:
        with self._lock:
            self._buf.append(item)

    def snapshot(self) -> list[Any]:
        with self._lock:
            return list(self._buf)

    def clear(self) -> None:
        with self._lock:
            self._buf.clear()

    def __len__(self) -> int:
        return len(self._buf)


def chunked(seq: list[Any], size: int) -> Iterable[list[Any]]:
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


def safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def truncate(text: str, limit: int = 120) -> str:
    text = text.replace("\r", " ").replace("\n", " ")
    return text if len(text) <= limit else text[: limit - 3] + "..."
