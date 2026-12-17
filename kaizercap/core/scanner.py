"""Port scanning, banner grabbing and active OS hints.

Connect scanning is the default because it needs no special privileges and is
what works everywhere. SYN scanning is available and uses one broadcast-style
batch per host; on Windows it needs Npcap, which KaizerCap already requires.
"""

from __future__ import annotations

import concurrent.futures as cf
import errno
import random
import socket
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from .. import util
from .dissect import service_for_port

# --------------------------------------------------------------------------- #
# port tables
# --------------------------------------------------------------------------- #
TOP_TCP = [
    21, 22, 23, 25, 53, 80, 88, 110, 111, 123, 135, 137, 138, 139, 143, 161,
    162, 179, 389, 443, 445, 464, 500, 512, 513, 514, 515, 548, 554, 587,
    623, 631, 636, 873, 902, 993, 995, 1025, 1080, 1099, 1433, 1521, 1723,
    1883, 1900, 2049, 2181, 2222, 2375, 2376, 3000, 3306, 3389, 4000, 4443,
    4444, 5000, 5060, 5353, 5432, 5555, 5601, 5900, 5985, 5986, 6379, 6443,
    7001, 7070, 8080, 8081, 8088, 8443, 8888, 9000, 9090, 9200, 9300, 10000,
    11211, 27017, 50000,
]

PORT_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
    161: "snmp", 389: "ldap", 443: "https", 445: "microsoft-ds", 515: "lpd",
    587: "submission", 631: "ipp", 636: "ldaps", 993: "imaps", 995: "pop3s",
    1080: "socks", 1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc", 5985: "winrm",
    6379: "redis", 8080: "http-proxy", 8443: "https-alt", 9200: "elasticsearch",
    11211: "memcached", 27017: "mongodb",
}


def top_ports(n: int = 100) -> list[int]:
    return TOP_TCP[: max(1, min(n, len(TOP_TCP)))]


def parse_port_spec(spec: str) -> list[int]:
    """Parse '80,443,8000-8100' or 'top100'."""
    spec = (spec or "").strip().lower()
    if not spec:
        return list(TOP_TCP)
    if spec.startswith("top"):
        try:
            return top_ports(int(spec[3:] or 100))
        except ValueError:
            return top_ports()
    if spec == "all":
        return list(range(1, 65536))
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, _, b = part.partition("-")
            try:
                lo, hi = int(a), int(b)
            except ValueError:
                continue
            if lo > hi:
                lo, hi = hi, lo
            lo = max(1, lo)
            hi = min(65535, hi)
            if hi - lo <= 65535:
                ports.update(range(lo, hi + 1))
        else:
            try:
                p = int(part)
            except ValueError:
                continue
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


# --------------------------------------------------------------------------- #
# results
# --------------------------------------------------------------------------- #
@dataclass
class PortResult:
    host: str
    port: int
    state: str = "open"
    service: str = ""
    banner: str = ""
    latency_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "host": self.host, "port": self.port, "state": self.state,
            "service": self.service or service_for_port(self.port),
            "banner": self.banner, "latency_ms": round(self.latency_ms, 1),
        }


# --------------------------------------------------------------------------- #
# connect scan
# --------------------------------------------------------------------------- #
def tcp_connect_scan(host: str, ports: Iterable[int], workers: int = 200,
                     timeout: float = 0.7, stop: threading.Event | None = None,
                     on_result: Callable[[PortResult], None] | None = None,
                     grab_banner: bool = True) -> list[PortResult]:
    ports = list(ports)
    out: list[PortResult] = []
    lock = threading.Lock()

    def probe(port: int) -> PortResult | None:
        if stop is not None and stop.is_set():
            return None
        t0 = time.perf_counter()
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            rc = sock.connect_ex((host, port))
            dt = (time.perf_counter() - t0) * 1000
            if rc == 0:
                res = PortResult(host, port, "open", service_for_port(port), latency_ms=dt)
                if grab_banner:
                    res.banner = banner_from_socket(sock, host, port, timeout=1.2)
                return res
            if rc in (errno.ECONNREFUSED, 10061):
                return None  # closed, not interesting
            return None
        except (socket.timeout, OSError):
            return None
        finally:
            try:
                sock.close()
            except OSError:
                pass

    with cf.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(probe, p): p for p in ports}
        for fut in cf.as_completed(futures):
            if stop is not None and stop.is_set():
                break
            try:
                res = fut.result()
            except Exception:
                res = None
            if res:
                with lock:
                    out.append(res)
                if on_result:
                    try:
                        on_result(res)
                    except Exception:
                        pass
    out.sort(key=lambda r: r.port)
    return out


def banner_from_socket(sock: socket.socket, host: str, port: int, timeout: float = 1.2) -> str:
    """Read a banner, nudging protocols that expect a client line first."""
    try:
        sock.settimeout(timeout)
    except OSError:
        return ""
    probes = {
        80: b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n" % host.encode(),
        8080: b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n" % host.encode(),
        443: b"",
        21: b"",
        22: b"",
        25: b"EHLO kaizercap\r\n",
        110: b"",
        143: b"a1 CAPABILITY\r\n",
        6379: b"PING\r\n",
        3306: b"",
        5900: b"",
    }
    try:
        payload = probes.get(port, b"\r\n")
        if payload:
            sock.sendall(payload)
        data = sock.recv(1024)
    except (socket.timeout, OSError):
        return ""
    if not data:
        return ""
    text = data.decode("latin-1", "replace")
    if port in (80, 8080) and text.startswith("HTTP/"):
        lines = text.split("\r\n")
        server = next((l for l in lines if l.lower().startswith("server:")), "")
        return (lines[0] + (" | " + server if server else "")).strip()[:200]
    return text.split("\r\n")[0][:200] if "\r\n" in text else text[:200]


def banner_grab(host: str, port: int, timeout: float = 2.0) -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        if sock.connect_ex((host, port)) != 0:
            return ""
        return banner_from_socket(sock, host, port, timeout)
    except OSError:
        return ""
    finally:
        try:
            sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# SYN scan
# --------------------------------------------------------------------------- #
@dataclass
class SynScanResult:
    host: str
    port: int
    state: str  # open | closed | filtered
    ttl: int = 0
    window: int = 0
    os_hint: str = ""


def syn_scan_host(host: str, ports: list[int], iface_key: str, src_port: int | None = None,
                  timeout: float = 2.0, retries: int = 2) -> list[SynScanResult]:
    """One SYN per port, matched against SYN-ACK / RST responses."""
    try:
        import scapy.all as s
        from scapy.layers.inet import IP, TCP
        from scapy.layers.l2 import Ether, ARP
    except Exception:
        return []

    mac = _resolve_mac(host, iface_key)
    if not mac:
        return []
    src_port = src_port or random.randint(40000, 60000)
    results: dict[int, SynScanResult] = {}

    for attempt in range(max(1, retries)):
        remaining = [p for p in ports if p not in results]
        if not remaining:
            break
        for batch in util.chunked(remaining, 300):
            pkts = [Ether(dst=mac) / IP(dst=host) /
                    TCP(sport=src_port, dport=p, flags="S", seq=random.randint(1, 2**31)) for p in batch]
            try:
                ans, _ = s.sr(pkts, iface=iface_key, timeout=timeout, verbose=0, retry=0)
            except Exception:
                return list(results.values())
            for sent, recv in ans:
                try:
                    if TCP not in recv or IP not in recv:
                        continue
                    flags = int(recv[TCP].flags)
                    port = int(recv[TCP].sport)
                    ttl = int(getattr(recv[IP], "ttl", 0))
                    win = int(getattr(recv[TCP], "window", 0))
                    if flags & 0x12:  # SYN+ACK
                        results[port] = SynScanResult(host, port, "open", ttl, win, _os_hint(ttl, win))
                        # politely close
                        try:
                            s.send(Ether(dst=mac) / IP(dst=host) /
                                   TCP(sport=src_port, dport=port, flags="R",
                                       seq=int(recv[TCP].ack)), verbose=0)
                        except Exception:
                            pass
                    elif flags & 0x04:  # RST
                        results.setdefault(port, SynScanResult(host, port, "closed"))
                except Exception:
                    continue
    return [results[p] for p in sorted(results)]


def syn_scan(subnet: str, ports: list[int], iface_key: str, timeout: float = 2.0,
             on_host: Callable[[str, list[SynScanResult]], None] | None = None,
             stop: threading.Event | None = None) -> dict[str, list[SynScanResult]]:
    from . import netinfo
    hosts = netinfo.subnet_hosts(subnet)
    out: dict[str, list[SynScanResult]] = {}
    for host in hosts:
        if stop is not None and stop.is_set():
            break
        res = syn_scan_host(host, ports, iface_key, timeout=timeout, retries=1)
        open_ports = [r for r in res if r.state == "open"]
        if open_ports:
            out[host] = open_ports
            if on_host:
                try:
                    on_host(host, open_ports)
                except Exception:
                    pass
    return out


def _resolve_mac(ip: str, iface_key: str) -> str | None:
    from . import netinfo
    return netinfo.mac_for_ip(ip, iface_key)


def _os_hint(ttl: int, window: int) -> str:
    if ttl <= 64:
        base = "Linux/Unix"
    elif ttl <= 128:
        base = "Windows"
    else:
        base = "Network device"
    if window == 65535 and ttl > 64:
        base += " (SackOK)"
    return base


# --------------------------------------------------------------------------- #
# UDP probe
# --------------------------------------------------------------------------- #
UDP_PROBES = {
    53: b"\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00\x00\x00",
    123: b"\x1b" + b"\x00" * 47,
    161: bytes.fromhex("302602010104067075626c6963a019020100020100020100300b300906052b060102010500"),
    1900: b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n\r\n",
    5353: b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00",
}


def udp_probe(host: str, port: int, timeout: float = 1.0) -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(UDP_PROBES.get(port, b"\x00"), (host, port))
        data, _ = sock.recvfrom(2048)
        return data[:64].hex()
    except (socket.timeout, OSError):
        return ""
    finally:
        sock.close()
