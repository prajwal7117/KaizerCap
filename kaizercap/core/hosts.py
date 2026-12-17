"""LAN host discovery and the shared host table.

Two discovery paths feed the same table:

* active  - an ARP sweep over the detected subnet (ettercap's host-list method)
* passive - every packet the capture engine sees updates first/last-seen and
            fills in MACs that were never resolved actively

The table is the single source of truth for targets, the UI grid and reports.
"""

from __future__ import annotations

import ipaddress
import threading
import time
from dataclasses import dataclass, field, asdict
from typing import Any, Callable, Iterable

from .. import util
from . import oui
from .events import EventBus, K


@dataclass
class Host:
    ip: str
    mac: str = ""
    vendor: str = ""
    hostname: str = ""
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    is_gateway: bool = False
    is_self: bool = False
    os_guess: str = ""
    ttl: int = 0
    packets: int = 0
    bytes: int = 0
    sent: int = 0
    received: int = 0
    open_ports: list[int] = field(default_factory=list)
    notes: str = ""
    alias: str = ""
    arp_replies: int = 0
    conflicts: int = 0

    def touch(self) -> None:
        self.last_seen = time.time()

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["age"] = round(time.time() - self.first_seen, 1)
        d["idle"] = round(time.time() - self.last_seen, 1)
        return d

    @property
    def label(self) -> str:
        return self.hostname or self.vendor or self.ip


def _host_sort_key(host: "Host") -> tuple[int, int]:
    """IPv4 first in numeric order, then IPv6 by value, then anything else."""
    try:
        addr = ipaddress.ip_address(str(host.ip).split("%", 1)[0])
        return (addr.version, int(addr))
    except ValueError:
        return (99, 0)


class HostTable:
    def __init__(self, bus: EventBus | None = None):
        self._hosts: dict[str, Host] = {}
        self._lock = threading.RLock()
        self.bus = bus
        self._self_ips: set[str] = set()
        self._gateway_ip = ""
        self._gateway_mac = ""
        self._cidr = ""

    # -- configuration ---------------------------------------------------- #
    def set_local(self, ips: Iterable[str], gateway_ip: str = "", gateway_mac: str = "",
                  cidr: str = "") -> None:
        with self._lock:
            self._self_ips = {str(ip).split("%", 1)[0] for ip in ips}
            self._gateway_ip = gateway_ip or ""
            self._gateway_mac = util.mac_norm(gateway_mac)
            if cidr:
                self._cidr = cidr
            if self._gateway_ip:
                h = self._hosts.get(self._gateway_ip)
                if h:
                    h.is_gateway = True
                    if self._gateway_mac:
                        h.mac = self._gateway_mac
            for ip in self._self_ips:
                h = self._hosts.get(ip)
                if h:
                    h.is_self = True
                    h.mac = h.mac or ""

    def is_self_ip(self, ip: str) -> bool:
        return str(ip).split("%", 1)[0] in self._self_ips

    @property
    def gateway_mac(self) -> str:
        return self._gateway_mac

    # -- mutation --------------------------------------------------------- #
    def upsert(self, ip: str, mac: str = "", *, vendor: str | None = None,
               hostname: str = "", ttl: int = 0, emit: bool = True) -> Host | None:
        ip = str(ip).split("%", 1)[0].strip()
        is_v4 = util.is_valid_ipv4(ip)
        if not is_v4 and not util.is_valid_ipv6(ip):
            return None
        mac = util.mac_norm(mac) if mac else ""
        with self._lock:
            known = self._hosts.get(ip)
            if (known is None and is_v4 and self._cidr and ip != self._gateway_ip
                    and ip not in self._self_ips
                    and not util.ip_in_cidr(ip, self._cidr)):
                # Remote server reached through the gateway: its source MAC is
                # the router's, so treating it as a LAN device is misleading.
                return None
        is_new = False
        changed = False
        with self._lock:
            h = self._hosts.get(ip)
            if h is None:
                h = Host(ip=ip)
                self._hosts[ip] = h
                is_new = True
            if mac and mac != h.mac:
                if h.mac and mac != h.mac:
                    h.conflicts += 1
                h.mac = mac
                h.vendor = vendor if vendor is not None else oui.vendor(mac)
                changed = True
            elif vendor is not None and not h.vendor:
                h.vendor = vendor
                changed = True
            if hostname and hostname != h.hostname:
                h.hostname = hostname
                changed = True
            if ttl:
                h.ttl = ttl
                guessed = guess_os_from_ttl(ttl)
                if guessed and guessed != h.os_guess:
                    h.os_guess = guessed
                    changed = True
            h.touch()
            if self._gateway_ip and ip == self._gateway_ip:
                h.is_gateway = True
            if ip in self._self_ips:
                h.is_self = True
            snapshot = h.to_dict() if (is_new or changed) else None
        if emit and snapshot and self.bus:
            self.bus.emit(K.HOST, snapshot)
        return h

    def bump_traffic(self, ip: str, nbytes: int = 0, *, sent: bool = False,
                     received: bool = False) -> None:
        with self._lock:
            h = self._hosts.get(ip)
            if h:
                h.packets += 1
                h.bytes += max(0, nbytes)
                if sent:
                    h.sent += max(0, nbytes)
                if received:
                    h.received += max(0, nbytes)
                h.touch()

    def add_arp_reply(self, ip: str, mac: str) -> int:
        with self._lock:
            h = self._hosts.get(ip)
            if not h:
                return 0
            h.arp_replies += 1
            return h.arp_replies

    def set_ports(self, ip: str, ports: list[int]) -> None:
        with self._lock:
            h = self._hosts.get(ip)
            if h:
                h.open_ports = sorted(set(ports))
        if h and self.bus:
            self.bus.emit(K.HOST, h.to_dict())

    def set_hostname(self, ip: str, hostname: str) -> None:
        with self._lock:
            h = self._hosts.get(ip)
            if h and hostname:
                h.hostname = hostname
        if h and self.bus:
            self.bus.emit(K.HOST, h.to_dict())

    def set_notes(self, ip: str, notes: str) -> None:
        with self._lock:
            h = self._hosts.get(ip)
            if h:
                h.notes = notes

    def set_alias(self, ip: str, alias: str) -> None:
        with self._lock:
            h = self._hosts.get(ip)
            if h:
                h.alias = (alias or "").strip()
        if h and self.bus:
            self.bus.emit(K.HOST, h.to_dict())

    # -- reading ---------------------------------------------------------- #
    def get(self, ip: str) -> Host | None:
        with self._lock:
            return self._hosts.get(ip)

    def all(self) -> list[Host]:
        with self._lock:
            return sorted(self._hosts.values(), key=_host_sort_key)

    def snapshot(self) -> list[dict[str, Any]]:
        return [h.to_dict() for h in self.all()]

    def count(self) -> int:
        with self._lock:
            return len(self._hosts)

    def gateway(self) -> Host | None:
        with self._lock:
            if self._gateway_ip and self._gateway_ip in self._hosts:
                return self._hosts[self._gateway_ip]
            for h in self._hosts.values():
                if h.is_gateway:
                    return h
        return None

    def clear(self) -> None:
        with self._lock:
            self._hosts.clear()

    def prune_stale(self, idle_seconds: float = 900) -> int:
        cutoff = time.time() - idle_seconds
        removed = 0
        with self._lock:
            for ip in [ip for ip, h in self._hosts.items() if h.last_seen < cutoff and not h.is_gateway]:
                del self._hosts[ip]
                removed += 1
        return removed


# --------------------------------------------------------------------------- #
# OS hints
# --------------------------------------------------------------------------- #
_TTL_HINTS = (
    (32, "Embedded / legacy"),
    (64, "Linux / Android / macOS / iOS"),
    (128, "Windows"),
    (255, "Network device"),
)


def guess_os_from_ttl(ttl: int) -> str:
    if ttl <= 0:
        return ""
    for limit, name in _TTL_HINTS:
        if ttl <= limit:
            # round up to the expected initial TTL
            return name
    return ""


def guess_os_tcp(pkt: Any) -> str:
    """Cheap passive OS guess from TCP options and window size."""
    try:
        from scapy.layers.inet import TCP
        if TCP not in pkt:
            return ""
        tcp = pkt[TCP]
        opts = dict(tcp.options or [])
        window = int(tcp.window)
        mss = opts.get("MSS")
        wscale = opts.get("WScale", None)
        sack = "SAckOK" in opts
        ts = "Timestamp" in opts
        if mss == 1460 and window in (8192, 16384, 65535) and not ts:
            return "Linux (legacy)"
        if ts and sack and wscale is not None:
            if window in (64240, 65160, 65535) and mss == 1460:
                return "Windows 10/11"
            if window in (65535, 29200, 5840) and mss == 1460:
                return "Linux"
            if window in (65535, 65465) and mss == 1440:
                return "macOS/iOS"
        if mss == 1460 and window == 65535 and not ts:
            return "Embedded (Linux 2.4)"
    except Exception:
        pass
    return ""


# --------------------------------------------------------------------------- #
# active sweep
# --------------------------------------------------------------------------- #
def arp_sweep(iface_key: str, cidr: str, bus: EventBus | None = None,
              table: HostTable | None = None, timeout: float = 2.0,
              retries: int = 2, chunk: int = 96,
              progress: Callable[[int, int], None] | None = None) -> int:
    """Broadcast ARP requests across a subnet and record responders."""
    candidates = netinfo_subnet_hosts(cidr)
    if not candidates:
        return 0
    total = len(candidates)
    found = 0
    done = 0
    try:
        import scapy.all as s
        from scapy.layers.l2 import Ether, ARP
    except Exception as exc:
        if bus:
            bus.log(f"ARP sweep unavailable: {exc}", "error")
        return 0

    for attempt in range(max(1, retries)):
        pending = [ip for ip in candidates if not (table and table.get(ip))]
        if not pending:
            break
        for batch in util.chunked(pending, chunk):
            try:
                pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=batch)
                ans, _ = s.srp(pkt, iface=iface_key, timeout=timeout, verbose=0)
            except Exception as exc:
                if bus:
                    bus.log(f"ARP sweep failed: {exc}", "error")
                return found
            for _, rcv in ans:
                try:
                    ip = str(rcv[ARP].psrc)
                    mac = util.mac_norm(rcv[ARP].hwsrc)
                except Exception:
                    continue
                if not util.is_valid_ipv4(ip) or not mac:
                    continue
                if table:
                    existing = table.get(ip)
                    if existing and existing.mac and existing.mac != mac:
                        # Same address answering from a different NIC: let the
                        # table record the conflict, but do not count it again.
                        table.upsert(ip, mac)
                    else:
                        table.upsert(ip, mac)
                        if existing is None:
                            found += 1
                else:
                    found += 1
                done += 1
                if progress:
                    progress(min(done, total), total)
            done = min(total, done + len(batch))
            if progress:
                progress(done, total)
    if bus:
        bus.log(f"ARP sweep complete: {table.count() if table else found} hosts known", "info")
    return found


def netinfo_subnet_hosts(cidr: str) -> list[str]:
    from . import netinfo
    return netinfo.subnet_hosts(cidr)


def passive_learn(pkt: Any, table: HostTable, iface_key: str = "", bus: EventBus | None = None) -> None:
    """Update the host table from any observed frame (IPv4 and IPv6)."""
    try:
        from scapy.layers.l2 import Ether, ARP
        from scapy.layers.inet import IP
        from scapy.layers.inet6 import IPv6
    except Exception:
        return

    if Ether in pkt:
        try:
            src_mac = util.mac_norm(pkt[Ether].src)
        except Exception:
            return
        try:
            size = len(bytes(pkt))
        except Exception:
            size = 0

        if IP in pkt:
            try:
                src_ip = str(pkt[IP].src)
                dst_ip = str(pkt[IP].dst)
                ttl = int(pkt[IP].ttl)
            except Exception:
                src_ip = dst_ip = ""
                ttl = 0
            if src_ip and util.is_valid_ipv4(src_ip) and not src_ip.startswith("0."):
                table.upsert(src_ip, src_mac, ttl=ttl, emit=False)
                table.bump_traffic(src_ip, size, sent=True)
            if dst_ip and util.is_valid_ipv4(dst_ip):
                table.upsert(dst_ip, "", emit=False)
                table.bump_traffic(dst_ip, size, received=True)

        elif IPv6 in pkt:
            try:
                src_ip = str(pkt[IPv6].src)
                dst_ip = str(pkt[IPv6].dst)
                hlim = int(pkt[IPv6].hlim)
            except Exception:
                src_ip = dst_ip = ""
                hlim = 0
            gw_mac = table.gateway_mac
            if src_ip and util.is_valid_ipv6(src_ip):
                # A remote host behind the router arrives with the router's
                # source MAC. Only the router's own link-local address belongs
                # in the LAN table under that MAC.
                existing = table.get(src_ip)
                behind_router = (gw_mac and src_mac == gw_mac and existing is None
                                 and not src_ip.lower().startswith("fe80"))
                if not behind_router:
                    table.upsert(src_ip, src_mac, ttl=hlim, emit=False)
                    table.bump_traffic(src_ip, size, sent=True)
            if dst_ip and util.is_valid_ipv6(dst_ip):
                # Without a resolved neighbour, only record destinations we
                # already know or that are link-local on this segment.
                if dst_ip.lower().startswith("fe80") or table.get(dst_ip) is not None:
                    table.upsert(dst_ip, "", emit=False)
                    table.bump_traffic(dst_ip, size, received=True)

    if ARP in pkt:
        try:
            arp = pkt[ARP]
            if int(arp.op) == 2:
                ip, mac = str(arp.psrc), util.mac_norm(arp.hwsrc)
                if util.is_valid_ipv4(ip) and mac:
                    table.upsert(ip, mac)
                    table.add_arp_reply(ip, mac)
        except Exception:
            return


def resolve_hostnames(table: HostTable, bus: EventBus | None = None,
                      limit: int = 96, workers: int = 24) -> int:
    """Reverse-DNS the table in the background."""
    targets = [h.ip for h in table.all() if not h.hostname][:limit]
    if not targets:
        return 0
    import concurrent.futures as cf
    from . import netinfo

    def _one(ip: str) -> tuple[str, str]:
        return ip, netinfo.hostname_for(ip, timeout=0.8)

    resolved = 0
    with cf.ThreadPoolExecutor(max_workers=workers) as pool:
        for ip, name in pool.map(_one, targets):
            if name:
                table.set_hostname(ip, name)
                resolved += 1
    if bus and resolved:
        bus.log(f"reverse DNS resolved {resolved} host name(s)", "info")
    return resolved
