"""Interface discovery, addressing, routing and ARP cache helpers.

Everything here is best-effort and defensive: a missing driver or a locked-down
adapter degrades a field to ``None`` instead of raising, because the GUI calls
:func:`detect` on every refresh.
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
import subprocess
import threading
from dataclasses import dataclass, field, asdict
from typing import Any

from .. import util


# --------------------------------------------------------------------------- #
# data model
# --------------------------------------------------------------------------- #
@dataclass
class IfaceInfo:
    key: str = ""                 # value to pass to scapy (device path or name)
    name: str = ""                # friendly name shown in the UI
    description: str = ""
    mac: str = ""
    ips: tuple[str, ...] = ()
    ip: str = ""                  # primary IPv4
    netmask: str = ""
    cidr: str = ""
    gateway: str = ""
    gateway_mac: str = ""
    gateway_ipv6: str = ""
    wireless: bool = False
    is_default: bool = False
    admin_up: bool = True
    kind: str = "unknown"         # ethernet | wifi | virtual | loopback | unknown
    virtual: bool = False         # VPN / tunnel / hypervisor / loopback adapter

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["ips"] = list(self.ips)
        return d

    @property
    def size(self) -> int:
        if not self.cidr or "/" not in self.cidr:
            return 0
        try:
            return ipaddress.ip_network(self.cidr, strict=False).num_addresses
        except ValueError:
            return 0

    def summary(self) -> str:
        return f"{self.name}  {self.ip or 'no-ip'}{('/' + str(util.mask_to_prefix(self.netmask))) if self.netmask else ''}  gw {self.gateway or '-'}"


# --------------------------------------------------------------------------- #
# scapy access (lazy)
# --------------------------------------------------------------------------- #
def _scapy():
    import scapy.all as s
    return s


def _friendly(iface: Any) -> str:
    for attr in ("name", "description", "network_name"):
        v = getattr(iface, attr, None)
        if v:
            return str(v)
    return str(iface)


# --------------------------------------------------------------------------- #
# adapter classification
# --------------------------------------------------------------------------- #
# Friendly names and descriptions both feed this. A VPN or hypervisor adapter
# often owns the default route (ProTUN, Wintun, WireGuard, vEthernet ...) but
# cannot see the LAN, so ingress selection must tell it apart from a real
# Ethernet or Wi-Fi card and prefer the physical one.
_LOOPBACK_MARKERS = ("loopback", "pseudo-interface", "pseudo interface")
_VIRTUAL_MARKERS = (
    "protun", "pro tun", "wintun", "wireguard", "tailscale", "zerotier",
    "openvpn", "tap-windows", "tap-windows6", "tap adapter", "tap device",
    "vpn", "anyconnect", "globalprotect", "fortinet", "fortissl", "sangfor",
    "easyconnect", "pulse secure", "sstp", "l2tp", "pptp", "ikev2", "ras async",
    "ras (", "wan miniport", "hyper-v", "vethernet", "vmware", "virtualbox",
    "vbox", "docker", "wsl", "default switch", "bluetooth", "teredo", "isatap",
    "6to4", "npcap loopback", "kernel debugger", "wi-fi direct",
    "local area connection*", "nordlynx", "mullvad", "warp", "cloudflare",
    "clash", "sing-box", "v2ray", "nekoray", "adguard", "hamachi",
    "radmin vpn", "softether", "tinc", "netbird", "utun", "tun2socks",
    "ssh tunnel", "check point", "checkpoint", "juniper", "virtual",
    "host-only", "bridged", "npf_loopback", "npf_wan",
)
_WIFI_MARKERS = ("wi-fi", "wifi", "wireless", "wlan", "802.11", "wlp", "wlx")
_ETHERNET_MARKERS = (
    "ethernet", "local area connection", "gbe", "gigabit", "realtek", "pci-e",
    "802.3", "usb lan", "usb ethernet", "lan adapter",
)
_STANDALONE_TUN_RE = re.compile(r"(?:^|[^a-z])(?:tun|tap|wg)\d*(?:[^a-z]|$)")


def classify_iface(name: str, description: str = "") -> str:
    """Best-effort kind for a network adapter from its name and description."""
    text = f"{name or ''} {description or ''}".strip().lower()
    if not text:
        return "unknown"
    if any(m in text for m in _LOOPBACK_MARKERS):
        return "loopback"
    if any(m in text for m in _VIRTUAL_MARKERS) or _STANDALONE_TUN_RE.search(text):
        return "virtual"
    if any(m in text for m in _WIFI_MARKERS):
        return "wifi"
    if any(m in text for m in _ETHERNET_MARKERS):
        return "ethernet"
    return "unknown"


def _iface_ips(iface: Any) -> list[str]:
    out: list[str] = []
    ips = getattr(iface, "ips", None)
    if isinstance(ips, dict):
        out.extend(str(v) for v in ips.values())
    elif isinstance(ips, (list, tuple)):
        out.extend(str(v) for v in ips)
    ip = getattr(iface, "ip", None)
    if ip:
        out.append(str(ip))
    v4: list[str] = []
    v6: list[str] = []
    for addr in out:
        addr = addr.split("%", 1)[0].strip()
        if util.is_valid_ipv4(addr) and addr != "0.0.0.0":
            if addr not in v4:
                v4.append(addr)
        elif util.is_valid_ipv6(addr):
            if addr not in v6:
                v6.append(addr)
    # IPv4 stays first so callers can treat ``ips[0]`` as the primary address.
    return v4 + v6


def _mask_for(iface_ip: str) -> str:
    """Find the connected netmask for an address from scapy's routing table."""
    try:
        conf = _scapy().conf
        candidates: list[str] = []
        for entry in conf.route.routes:
            try:
                net, mask, gw, iface, addr, metric = entry[:6]
            except (TypeError, ValueError):
                continue
            if gw not in (0, "0.0.0.0"):
                continue
            try:
                addr_s = str(addr)
            except Exception:
                continue
            if addr_s != iface_ip:
                continue
            m = util.int_to_ip(int(mask)) if isinstance(mask, int) else str(mask)
            if not util.is_valid_ipv4(m) or m == "0.0.0.0":
                continue
            prefix = util.mask_to_prefix(m)
            if prefix in (0, 32):
                continue  # host routes and defaults are not the subnet
            candidates.append(m)
        if not candidates:
            return ""
        # most specific non-host route wins
        return max(candidates, key=util.mask_to_prefix)
    except Exception:
        return ""


def default_route() -> tuple[Any | None, str, str]:
    """Return (scapy iface, local ip, gateway ip) for the default route."""
    try:
        conf = _scapy().conf
        iface, ip, gw = conf.route.route("0.0.0.0")
        return iface, str(ip), str(gw)
    except Exception:
        return None, "", ""


# --------------------------------------------------------------------------- #
# platform fallbacks
# --------------------------------------------------------------------------- #
def _parse_ipconfig(text: str) -> dict[str, dict[str, str]]:
    """Very small ipconfig parser: adapter name -> {ip, mask, gateway}."""
    out: dict[str, dict[str, str]] = {}
    current = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.endswith(":") and not line.startswith(("IPv4", "Subnet", "Default", "Gateway", "Media", "Connection")):
            current = line[:-1].strip()
            out.setdefault(current, {})
            continue
        m = re.search(r"IPv4 Address[.\s]*:\s*([0-9.]+)", line)
        if m and current:
            out[current]["ip"] = m.group(1)
        m = re.search(r"Subnet Mask[.\s]*:\s*([0-9.]+)", line)
        if m and current:
            out[current]["netmask"] = m.group(1)
        m = re.search(r"Default Gateway[.\s]*:\s*([0-9a-fA-F:.%]+)", line)
        if m and current:
            value = m.group(1)
            if ":" in value:
                out[current].setdefault("gateway6", value)
            elif "gateway" not in out[current]:
                out[current]["gateway"] = value
        m = re.search(r"IPv6 Address[.\s]*:\s*([0-9a-fA-F:]+)", line)
        if m and current:
            value = m.group(1)
            if value and "ip6" not in out[current]:
                out[current]["ip6"] = value
    return out


def _ipconfig() -> dict[str, dict[str, str]]:
    if not util.is_windows():
        return {}
    try:
        proc = subprocess.run(
            ["ipconfig"], capture_output=True, text=True, timeout=8,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        return _parse_ipconfig(proc.stdout or "")
    except Exception:
        return {}


def _match_ipconfig(name: str, cfg: dict[str, dict[str, str]], ip: str) -> dict[str, str]:
    for key, val in cfg.items():
        if val.get("ip") == ip:
            return val
    lowered = name.lower()
    for key, val in cfg.items():
        if key.lower() in lowered or lowered in key.lower():
            return val
    return {}


# --------------------------------------------------------------------------- #
# enumeration
# --------------------------------------------------------------------------- #
def list_ifaces(include_down: bool = False) -> list[IfaceInfo]:
    result: list[IfaceInfo] = []
    try:
        s = _scapy()
    except Exception:
        return result

    _, def_ip, def_gw = default_route()
    cfg = _ipconfig()

    try:
        values = list(s.conf.ifaces.values())
    except Exception:
        values = []

    for iface in values:
        ips = _iface_ips(iface)
        mac = util.mac_norm(getattr(iface, "mac", "") or "")
        name = _friendly(iface)
        desc = str(getattr(iface, "description", "") or "")
        if not mac and not ips:
            continue
        v4 = [a for a in ips if util.is_valid_ipv4(a)]
        primary = v4[0] if v4 else ""
        is_default = bool(def_ip and def_ip in ips)
        if not include_down and not primary and not is_default:
            continue

        info_cfg = _match_ipconfig(name + " " + desc, cfg, primary)
        mask = info_cfg.get("netmask") or (_mask_for(primary) if primary else "")
        if mask and not util.is_valid_ipv4(mask):
            mask = ""
        gw = ""
        if is_default:
            gw = def_gw if def_gw and def_gw != "0.0.0.0" else info_cfg.get("gateway", "")
        elif info_cfg.get("gateway"):
            gw = info_cfg["gateway"]

        cidr = ""
        if primary and mask:
            cidr = f"{util.network_address(primary, mask)}/{util.mask_to_prefix(mask)}"

        key = str(getattr(iface, "network_name", None) or name)
        kind = classify_iface(name, desc)
        wireless = kind == "wifi" or any(
            t in (name + " " + desc).lower()
            for t in ("wi-fi", "wifi", "wireless", "wlan", "802.11"))
        virtual = kind in ("virtual", "loopback")
        ips_list = list(ips)
        ip6_cfg = info_cfg.get("ip6", "")
        if ip6_cfg and util.is_valid_ipv6(ip6_cfg) and ip6_cfg not in ips_list:
            ips_list.append(ip6_cfg)
        result.append(IfaceInfo(
            key=key, name=name, description=desc, mac=mac, ips=tuple(ips_list),
            ip=primary, netmask=mask, cidr=cidr, gateway=gw or "",
            gateway_ipv6=info_cfg.get("gateway6", ""),
            wireless=wireless, is_default=is_default,
            kind=kind, virtual=virtual,
        ))

    # On some Windows builds scapy's ifaces carry no IPv4; supplement with ipconfig.
    if not result and cfg:
        for name, val in cfg.items():
            ip = val.get("ip", "")
            if not util.is_valid_ipv4(ip):
                continue
            mask = val.get("netmask", "")
            gw = val.get("gateway", "")
            cidr = f"{util.network_address(ip, mask)}/{util.mask_to_prefix(mask)}" if mask else ""
            result.append(IfaceInfo(key=name, name=name, ip=ip, ips=(ip,), netmask=mask,
                                    cidr=cidr, gateway=gw, is_default=(ip == def_ip)))

    # Physical adapters first, then the default-route owner, then by address.
    result.sort(key=lambda i: (i.virtual, not i.is_default, not i.ip, i.name))
    return result


def _detect_rank(i: IfaceInfo) -> tuple[int, int, int, int]:
    """Sort key for auto interface selection (lower is better).

    Physical adapters always beat tunnel/VPN/hypervisor ones: a VPN adapter
    can own the default route yet see none of the LAN, and ARP interception on
    it would poison nobody. Among physical cards the default route wins, then
    the one with a gateway, then Ethernet over Wi-Fi on a tie.
    """
    physical = not i.virtual and i.kind != "loopback"
    has_gw = bool(i.gateway)
    private = bool(i.ip) and util.is_private_ip(i.ip)
    kind_ord = {"ethernet": 0, "wifi": 1, "unknown": 2}.get(i.kind, 3)
    if physical and i.is_default and has_gw:
        bucket = 0
    elif physical and has_gw:
        bucket = 1
    elif physical and private:
        bucket = 2
    elif physical:
        bucket = 3
    elif i.is_default and has_gw:
        bucket = 4
    elif i.is_default:
        bucket = 5
    elif private:
        bucket = 6
    else:
        bucket = 7
    return bucket, kind_ord, int(not has_gw), int(not i.is_default)


def detect(preferred: str | None = None) -> IfaceInfo | None:
    """Pick the interface the user almost certainly means.

    An explicit ``preferred`` name/path always wins when it matches a live
    adapter. Otherwise physical Ethernet/Wi-Fi is preferred over VPN tunnels
    and hypervisor switches, even when the tunnel owns the default route.
    """
    ifaces = list_ifaces(include_down=False)
    if not ifaces:
        ifaces = list_ifaces(include_down=True)
    if not ifaces:
        return None
    if preferred:
        p = preferred.lower()
        for i in ifaces:
            if p in (i.key.lower(), i.name.lower(), i.description.lower()) or p in i.name.lower():
                return i
    live = [i for i in ifaces if i.ip and util.is_valid_ipv4(i.ip)]
    if not live:
        return ifaces[0]
    return min(live, key=_detect_rank)


def by_key(key: str) -> IfaceInfo | None:
    for i in list_ifaces(include_down=True):
        if key in (i.key, i.name):
            return i
    return None


# --------------------------------------------------------------------------- #
# ARP cache
# --------------------------------------------------------------------------- #
def arp_table() -> dict[str, str]:
    """Parse the OS neighbour cache into ip -> mac."""
    out: dict[str, str] = {}
    if util.is_windows():
        try:
            proc = subprocess.run(
                ["arp", "-a"], capture_output=True, text=True, timeout=6,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            for line in (proc.stdout or "").splitlines():
                m = re.search(r"([0-9]{1,3}(?:\.[0-9]{1,3}){3})\s+([0-9a-fA-F-]{17})", line)
                if m:
                    out[m.group(1)] = util.mac_norm(m.group(2))
        except Exception:
            pass
        return out
    # linux / bsd
    for path, pattern in (
        ("/proc/net/arp", r"^(\S+)\s+\S+\s+\S+\s+(\S+)\s+\S+\s+\S+"),
        ("/proc/net/nf_arp", None),
    ):
        if not pattern or not os.path.exists(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                next(fh, None)
                for line in fh:
                    m = re.match(pattern, line)
                    if m and m.group(2) != "00:00:00:00:00:00":
                        out[m.group(1)] = util.mac_norm(m.group(2))
        except OSError:
            pass
    return out


def mac_for_ip(ip: str, iface_key: str | None = None, timeout: float = 1.5) -> str | None:
    """ARP-resolve a single address, falling back to the OS cache."""
    cached = arp_table().get(ip)
    if cached and cached != "00:00:00:00:00:00":
        return cached
    try:
        s = _scapy()
        from scapy.layers.l2 import Ether, ARP
        pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip)
        ans, _ = s.srp(pkt, iface=iface_key, timeout=timeout, verbose=0)
        for _, rcv in ans:
            mac = util.mac_norm(rcv[ARP].hwsrc)
            if mac:
                return mac
    except Exception:
        return None
    return None


def mac_for_ip_multi(ips: list[str], iface_key: str | None = None, timeout: float = 2.0) -> dict[str, str]:
    """Resolve many addresses with one broadcast sweep."""
    out: dict[str, str] = {}
    if not ips:
        return out
    try:
        s = _scapy()
        from scapy.layers.l2 import Ether, ARP
        for batch in util.chunked(ips, 64):
            pkt = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=batch)
            ans, _ = s.srp(pkt, iface=iface_key, timeout=timeout, verbose=0)
            for _, rcv in ans:
                out[str(rcv[ARP].psrc)] = util.mac_norm(rcv[ARP].hwsrc)
    except Exception:
        pass
    return out


# --------------------------------------------------------------------------- #
# forwarding toggles
# --------------------------------------------------------------------------- #
def get_ip_forwarding() -> bool | None:
    if util.is_windows():
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters") as k:
                val, _ = winreg.QueryValueEx(k, "IPEnableRouter")
                return bool(int(val))
        except Exception:
            return None
    try:
        with open("/proc/sys/net/ipv4/ip_forward", "r", encoding="utf-8") as fh:
            return fh.read().strip() == "1"
    except OSError:
        return None


def set_ip_forwarding(enable: bool) -> tuple[bool, str]:
    """Toggle kernel forwarding. KaizerCap forwards in userspace by default, so
    this is a convenience for people who prefer the OS to route for them."""
    if util.is_windows():
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                                r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters",
                                0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "IPEnableRouter", 0, winreg.REG_DWORD, 1 if enable else 0)
        except Exception as exc:
            return False, f"registry write failed: {exc}"
        svc = ["sc", "start", "RemoteAccess"] if enable else ["sc", "stop", "RemoteAccess"]
        try:
            proc = subprocess.run(svc, capture_output=True, text=True, timeout=15,
                                  creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            note = (proc.stdout or proc.stderr or "").strip().splitlines()
            tail = note[-1] if note else ""
            return True, f"IPEnableRouter={int(enable)}; service: {tail}"
        except Exception as exc:
            return True, f"IPEnableRouter={int(enable)}; service call failed: {exc}"
    try:
        with open("/proc/sys/net/ipv4/ip_forward", "w", encoding="utf-8") as fh:
            fh.write("1\n" if enable else "0\n")
        return True, f"ip_forward={'1' if enable else '0'}"
    except OSError as exc:
        return False, f"sysctl write failed: {exc}"


# --------------------------------------------------------------------------- #
# local addresses / misc
# --------------------------------------------------------------------------- #
def local_ipv4_addresses() -> list[str]:
    ips: set[str] = set()
    try:
        for i in list_ifaces(include_down=True):
            ips.update(i.ips)
    except Exception:
        pass
    try:
        host = socket.gethostname()
        for res in socket.getaddrinfo(host, None, socket.AF_INET):
            ips.add(res[4][0])
    except Exception:
        pass
    return sorted(ips)


def hostname_for(ip: str, timeout: float = 1.0) -> str:
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ""
    finally:
        socket.setdefaulttimeout(old)


def guess_gateway_mac(info: IfaceInfo) -> str:
    if not info.gateway:
        return ""
    return mac_for_ip(info.gateway, info.key) or ""


def subnet_hosts(cidr: str) -> list[str]:
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return []
    if net.num_addresses > 4096:
        # Do not hand a /8 to an ARP sweep by accident.
        return [str(h) for h in list(net.hosts())[:4096]]
    return [str(h) for h in net.hosts()]


class DetectCache:
    """Caches auto-detection so the GUI polls cheaply."""

    def __init__(self, ttl: float = 10.0):
        self.ttl = ttl
        self._ts = 0.0
        self._info: IfaceInfo | None = None
        self._lock = threading.Lock()

    def get(self, force: bool = False) -> IfaceInfo | None:
        import time
        with self._lock:
            if force or not self._info or time.time() - self._ts > self.ttl:
                self._info = detect()
                self._ts = time.time()
            return self._info
