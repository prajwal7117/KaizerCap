"""Native Npcap transmit path.

scapy's ``sendp()`` does a lot of work per frame: interface lookup, layer
serialisation, checksum hooks and a Python-level socket wrapper. For a
forwarder that has to push tens of thousands of frames a second that overhead
is the bottleneck, not libpcap.

This module keeps one ``pcap_t`` open per interface and hands *pre-built*
Ethernet frames straight to ``pcap_sendpacket()``. Callers that already have
bytes - the byte-level fast path in :class:`L2Forwarder`, the ARP/NDP
poisoners, the redirector - skip scapy's serialiser for the common case and
fall back automatically when the native handle cannot be opened.

Modelled on bettercap's ``packets.Queue`` (a single pcap handle used for both
capture and ``WritePacketData``) but limited to transmit, so a failure here can
never take capture down with it.
"""

from __future__ import annotations

import ctypes
import os
import threading
from typing import Iterable

# --------------------------------------------------------------------------- #
# libpcap bindings (Windows / Npcap; also works with libpcap on unix)
# --------------------------------------------------------------------------- #
PCAP_ERRBUF_SIZE = 256


class _timeval(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long)]


class _pcap_pkthdr(ctypes.Structure):
    _fields_ = [("ts", _timeval), ("caplen", ctypes.c_uint32), ("len", ctypes.c_uint32)]


class _pcap_if(ctypes.Structure):
    pass


_pcap_if._fields_ = [
    ("next", ctypes.POINTER(_pcap_if)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.c_void_p),
    ("flags", ctypes.c_uint32),
]


def _load_wpcap():
    candidates: list[str] = []
    if os.name == "nt":
        root = os.environ.get("SystemRoot", r"C:\Windows")
        candidates.extend([
            os.path.join(root, "System32", "Npcap", "wpcap.dll"),
            os.path.join(root, "System32", "wpcap.dll"),
        ])
    candidates.extend(["wpcap.dll", "libpcap.so.1", "libpcap.so", "libpcap.dylib"])
    for path in candidates:
        try:
            if os.name == "nt" and os.sep in path and not os.path.exists(path):
                continue
            return ctypes.WinDLL(path) if os.name == "nt" else ctypes.CDLL(path)
        except OSError:
            continue
    return None


_lib = _load_wpcap()
_LOCAL = threading.local()


def _bind(lib) -> None:
    if getattr(lib, "_kaizer_bound", False):
        return
    lib.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int,
                                   ctypes.c_int, ctypes.c_char_p]
    lib.pcap_open_live.restype = ctypes.c_void_p
    lib.pcap_close.argtypes = [ctypes.c_void_p]
    lib.pcap_sendpacket.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ubyte), ctypes.c_int]
    lib.pcap_sendpacket.restype = ctypes.c_int
    lib.pcap_geterr.argtypes = [ctypes.c_void_p]
    lib.pcap_geterr.restype = ctypes.c_char_p
    lib.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(_pcap_if)), ctypes.c_char_p]
    lib.pcap_findalldevs.restype = ctypes.c_int
    lib.pcap_freealldevs.argtypes = [ctypes.POINTER(_pcap_if)]
    lib.pcap_sendqueue_alloc.argtypes = [ctypes.c_uint]
    lib.pcap_sendqueue_alloc.restype = ctypes.c_void_p
    lib.pcap_sendqueue_queue.argtypes = [ctypes.c_void_p, ctypes.POINTER(_pcap_pkthdr),
                                         ctypes.POINTER(ctypes.c_ubyte)]
    lib.pcap_sendqueue_queue.restype = ctypes.c_int
    lib.pcap_sendqueue_transmit.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_int]
    lib.pcap_sendqueue_transmit.restype = ctypes.c_int
    lib.pcap_sendqueue_destroy.argtypes = [ctypes.c_void_p]
    lib.pcap_setmintocopy.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.pcap_setmintocopy.restype = ctypes.c_int
    try:
        lib.pcap_setbuff.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.pcap_setbuff.restype = ctypes.c_int
    except AttributeError:
        pass
    lib._kaizer_bound = True


if _lib is not None:
    try:
        _bind(_lib)
    except Exception:  # pragma: no cover - partial libpcap builds
        _lib = None


def available() -> bool:
    return _lib is not None


def device_list() -> list[tuple[str, str]]:
    """Return (device_name, description) pairs from pcap_findalldevs()."""
    if _lib is None:
        return []
    out: list[tuple[str, str]] = []
    errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
    alldevs = ctypes.POINTER(_pcap_if)()
    if _lib.pcap_findalldevs(ctypes.byref(alldevs), errbuf) != 0:
        return out
    try:
        node = alldevs
        seen = 0
        while node and seen < 512:
            seen += 1
            dev = node.contents
            name = dev.name.decode("utf-8", "replace") if dev.name else ""
            desc = dev.description.decode("utf-8", "replace") if dev.description else ""
            if name:
                out.append((name, desc))
            node = dev.next
    finally:
        try:
            _lib.pcap_freealldevs(alldevs)
        except Exception:
            pass
    return out


def _resolve_device(iface_key: str) -> str | None:
    """Map a scapy interface key to a pcap device name.

    scapy on Windows hands out ``\\Device\\NPF_{GUID}`` and that is exactly what
    pcap_open_live wants, but users can also pass a friendly name and libpcap
    builds differ in spelling, so match on the GUID first and fall back to a
    substring match against the description.
    """
    if not iface_key:
        return None
    devices = device_list()
    names = [n for n, _ in devices]
    if iface_key in names:
        return iface_key

    key = iface_key.strip()
    # Windows GUID form: match any device whose name carries the same GUID.
    guid = ""
    if "{" in key and "}" in key:
        guid = key[key.index("{"): key.index("}") + 1]
    if guid:
        for name in names:
            if guid in name:
                return name

    low = key.lower()
    for name, desc in devices:
        if low == name.lower() or low == desc.lower():
            return name
    for name, desc in devices:
        if low and (low in name.lower() or low in desc.lower()):
            return name
    return None


class NativeSender:
    """One persistent pcap handle used purely for transmission."""

    def __init__(self, iface_key: str, snaplen: int = 65536, buffermb: int = 8):
        self.iface_key = iface_key
        self.device = ""
        self._handle = None
        self._lock = threading.RLock()
        self.sent = 0
        self.bytes = 0
        self.errors = 0
        self.last_error = ""
        if _lib is None:
            self.last_error = "wpcap.dll not available"
            return
        device = _resolve_device(iface_key)
        if not device:
            self.last_error = f"no pcap device matched {iface_key!r}"
            return
        errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
        handle = _lib.pcap_open_live(device.encode("utf-8"), int(snaplen), 0, 1, errbuf)
        if not handle:
            self.last_error = errbuf.value.decode("utf-8", "replace") or "pcap_open_live failed"
            return
        self.device = device
        self._handle = handle
        # Bigger kernel ring + lower copy threshold. Transmit-only handles
        # ignore these on some drivers, so failures are not fatal.
        try:
            _lib.pcap_setbuff(handle, int(buffermb) * 1024 * 1024)
        except Exception:
            pass
        try:
            _lib.pcap_setmintocopy(handle, 0)
        except Exception:
            pass

    @property
    def ok(self) -> bool:
        return self._handle is not None

    def send(self, raw: bytes) -> bool:
        if self._handle is None or not raw:
            return False
        n = len(raw)
        with self._lock:
            try:
                buf = (ctypes.c_ubyte * n).from_buffer_copy(raw)
                rc = _lib.pcap_sendpacket(self._handle, buf, n)
            except Exception as exc:  # pragma: no cover - driver specific
                self.errors += 1
                self.last_error = str(exc)
                return False
            if rc != 0:
                self.errors += 1
                try:
                    self.last_error = (_lib.pcap_geterr(self._handle) or b"").decode("utf-8", "replace")
                except Exception:
                    self.last_error = "pcap_sendpacket failed"
                return False
            self.sent += 1
            self.bytes += n
            return True

    def send_batch(self, frames: Iterable[bytes]) -> int:
        """Queue frames and transmit them with a single driver call.

        Returns the number of frames accepted. Falls back to per-frame sends
        when the queue API is unavailable, so callers can always use it.
        """
        if self._handle is None:
            return 0
        frames = [f for f in frames if f]
        if not frames:
            return 0
        try:
            total = sum(len(f) for f in frames)
            queue = _lib.pcap_sendqueue_alloc(max(total + 2048, 65536))
            if not queue:
                raise RuntimeError("sendqueue alloc failed")
        except Exception:
            return sum(1 for f in frames if self.send(f))
        try:
            now = _timeval(0, 0)
            queued = 0
            for raw in frames:
                n = len(raw)
                buf = (ctypes.c_ubyte * n).from_buffer_copy(raw)
                hdr = _pcap_pkthdr(ts=now, caplen=n, len=n)
                if _lib.pcap_sendqueue_queue(queue, ctypes.byref(hdr), buf) != 0:
                    break
                queued += 1
            # Frames the queue refused (allocation cap reached mid-batch) are
            # still owed a transmit attempt; dropping them silently would lose
            # forwarded traffic for no visible reason.
            rest = frames[queued:]
            if not queued:
                return sum(1 for f in rest if self.send(f))
            rc = -1
            with self._lock:
                rc = _lib.pcap_sendqueue_transmit(self._handle, queue, 0)
                if rc == 0:
                    self.sent += queued
                    self.bytes += sum(len(f) for f in frames[:queued])
            if rc != 0:
                self.errors += 1
                self.last_error = "pcap_sendqueue_transmit failed"
                return 0
            if rest:
                return queued + sum(1 for f in rest if self.send(f))
            return queued
        except Exception:
            return sum(1 for f in frames if self.send(f))
        finally:
            try:
                _lib.pcap_sendqueue_destroy(queue)
            except Exception:
                pass

    def close(self) -> None:
        with self._lock:
            handle, self._handle = self._handle, None
            if handle is not None and _lib is not None:
                try:
                    _lib.pcap_close(handle)
                except Exception:
                    pass
