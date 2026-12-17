"""Native Npcap capture & write — ctypes, no scapy in the hot path.

Provides:
- NativeCapture: pcap_next_ex loop with BPF filter, raw callback per frame
- RawPcapWriter: write pcap files directly from raw bytes (for full fidelity)
- NativeSender integration via fastsend.NativeSender

All Windows-first; works on Linux/macOS with libpcap if symbols match.
"""

from __future__ import annotations

import ctypes
import os
import struct
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

# --------------------------------------------------------------------------- #
# libpcap / wpcap bindings
# --------------------------------------------------------------------------- #
PCAP_ERRBUF_SIZE = 256
PCAP_OPENFLAG_PROMISCUOUS = 1
PCAP_NETMASK_UNKNOWN = 0xFFFFFFFF


class _timeval(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long)]


class _pcap_pkthdr(ctypes.Structure):
    _fields_ = [("ts", _timeval), ("caplen", ctypes.c_uint32), ("len", ctypes.c_uint32)]


class _bpf_program(ctypes.Structure):
    _fields_ = [("bf_len", ctypes.c_uint), ("bf_insns", ctypes.c_void_p)]


class _pcap_if(ctypes.Structure):
    pass


_pcap_if._fields_ = [
    ("next", ctypes.POINTER(_pcap_if)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.c_void_p),
    ("flags", ctypes.c_uint32),
]


# Load wpcap.dll / libpcap
def _load_pcap():
    candidates = []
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


_lib = _load_pcap()


def _bind(lib):
    if getattr(lib, "_kaizer_bound", False):
        return
    lib.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int,
                                   ctypes.c_int, ctypes.c_char_p]
    lib.pcap_open_live.restype = ctypes.c_void_p
    # pcap_create / pcap_activate are required for monitor (rfmon) mode.
    lib.pcap_create.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
    lib.pcap_create.restype = ctypes.c_void_p
    lib.pcap_set_snaplen.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.pcap_set_snaplen.restype = ctypes.c_int
    lib.pcap_set_promisc.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.pcap_set_promisc.restype = ctypes.c_int
    lib.pcap_set_timeout.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.pcap_set_timeout.restype = ctypes.c_int
    lib.pcap_set_buffer_size.argtypes = [ctypes.c_void_p, ctypes.c_int]
    lib.pcap_set_buffer_size.restype = ctypes.c_int
    if hasattr(lib, "pcap_set_rfmon"):
        lib.pcap_set_rfmon.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.pcap_set_rfmon.restype = ctypes.c_int
    if hasattr(lib, "pcap_can_set_rfmon"):
        lib.pcap_can_set_rfmon.argtypes = [ctypes.c_void_p]
        lib.pcap_can_set_rfmon.restype = ctypes.c_int
    lib.pcap_activate.argtypes = [ctypes.c_void_p]
    lib.pcap_activate.restype = ctypes.c_int
    lib.pcap_close.argtypes = [ctypes.c_void_p]
    lib.pcap_next_ex.argtypes = [ctypes.c_void_p,
                                 ctypes.POINTER(ctypes.POINTER(_pcap_pkthdr)),
                                 ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte))]
    lib.pcap_next_ex.restype = ctypes.c_int
    lib.pcap_compile.argtypes = [ctypes.c_void_p, ctypes.POINTER(_bpf_program),
                                 ctypes.c_char_p, ctypes.c_int, ctypes.c_uint32]
    lib.pcap_compile.restype = ctypes.c_int
    lib.pcap_setfilter.argtypes = [ctypes.c_void_p, ctypes.POINTER(_bpf_program)]
    lib.pcap_setfilter.restype = ctypes.c_int
    lib.pcap_freecode.argtypes = [ctypes.POINTER(_bpf_program)]
    lib.pcap_geterr.argtypes = [ctypes.c_void_p]
    lib.pcap_geterr.restype = ctypes.c_char_p
    lib.pcap_setnonblock.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p]
    lib.pcap_setnonblock.restype = ctypes.c_int
    lib.pcap_datalink.argtypes = [ctypes.c_void_p]
    lib.pcap_datalink.restype = ctypes.c_int
    lib.pcap_snapshot.argtypes = [ctypes.c_void_p]
    lib.pcap_snapshot.restype = ctypes.c_int
    lib.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(_pcap_if)), ctypes.c_char_p]
    lib.pcap_findalldevs.restype = ctypes.c_int
    lib.pcap_freealldevs.argtypes = [ctypes.POINTER(_pcap_if)]
    lib._kaizer_bound = True


if _lib is not None:
    try:
        _bind(_lib)
    except Exception:
        _lib = None


def available() -> bool:
    return _lib is not None


def device_list() -> list[tuple[str, str]]:
    """Return (device_name, description) from pcap_findalldevs()."""
    if _lib is None:
        return []
    out = []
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


def _resolve_device(iface_key: str) -> Optional[str]:
    """Map scapy iface key to pcap device name."""
    if not iface_key:
        return None
    devices = device_list()
    names = [n for n, _ in devices]
    if iface_key in names:
        return iface_key
    # Windows GUID match
    guid = ""
    if "{" in iface_key and "}" in iface_key:
        guid = iface_key[iface_key.index("{"): iface_key.index("}") + 1]
    if guid:
        for name in names:
            if guid in name:
                return name
    low = iface_key.lower()
    for name, desc in devices:
        if low in name.lower() or low in desc.lower():
            return name
    return None


# --------------------------------------------------------------------------- #
# Raw pcap writer (global header + per-packet headers)
# --------------------------------------------------------------------------- #
PCAP_MAGIC = 0xa1b2c3d4
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 4
PCAP_LINKTYPE_ETHERNET = 1


class RawPcapWriter:
    """Write raw Ethernet frames to a pcap file — no scapy needed."""

    def __init__(self, path: str, snaplen: int = 65536):
        os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        self._fh = open(path, "wb")
        # global header: magic, version_major, version_minor, thiszone, sigfigs, snaplen, network
        self._fh.write(struct.pack(
            "=IHHIIII",
            PCAP_MAGIC, PCAP_VERSION_MAJOR, PCAP_VERSION_MINOR,
            0, 0, snaplen, PCAP_LINKTYPE_ETHERNET
        ))
        self._path = path
        self.packets = 0
        self.bytes = 0
        # The capture thread writes while the UI thread may stop the recording,
        # so every file operation is serialised behind one lock.
        self._lock = threading.Lock()

    def write(self, raw: bytes, ts: Optional[float] = None) -> bool:
        if ts is None:
            ts = time.time()
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        caplen = len(raw)
        with self._lock:
            if self._fh.closed:
                return False
            try:
                self._fh.write(struct.pack("=IIII", sec, usec, caplen, caplen))
                self._fh.write(raw)
            except (OSError, ValueError):
                return False
            self.packets += 1
            self.bytes += caplen
            return True

    def flush(self) -> None:
        with self._lock:
            try:
                self._fh.flush()
            except (OSError, ValueError):
                pass

    def close(self) -> str:
        with self._lock:
            try:
                self._fh.close()
            except Exception:
                pass
        return self._path


# --------------------------------------------------------------------------- #
# Native capture engine
# --------------------------------------------------------------------------- #
@dataclass
class NativeStats:
    packets: int = 0
    bytes: int = 0
    drops: int = 0
    ifdrops: int = 0
    started: float = field(default_factory=time.time)
    last_ts: float = 0.0


class NativeCapture:
    """Capture loop using pcap_next_ex. Runs in a dedicated thread."""

    def __init__(
        self,
        iface_key: str,
        bpf: str = "ip or arp or ip6",
        snaplen: int = 65536,
        buffermb: int = 8,
        timeout_ms: int = 10,
        promisc: bool = True,
        rfmon: bool = False,
    ):
        self.iface_key = iface_key
        self.bpf = bpf
        self.snaplen = snaplen
        self.buffermb = buffermb
        self.timeout_ms = timeout_ms
        self.promisc = promisc
        self.rfmon = rfmon

        self._handle: Optional[ctypes.c_void_p] = None
        self._device = ""
        self._thread: Optional[threading.Thread] = None
        self._stop = threading.Event()
        self._callback: Optional[Callable[[bytes, float], None]] = None
        self._raw_writer: Optional[RawPcapWriter] = None
        self.stats = NativeStats()
        self.last_error = ""
        self._bpf_prog = _bpf_program()

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def set_callback(self, fn: Callable[[bytes, float], None]) -> None:
        self._callback = fn

    def start_pcap(self, path: str) -> tuple[bool, str]:
        try:
            self._raw_writer = RawPcapWriter(path, self.snaplen)
            return True, path
        except Exception as exc:
            return False, str(exc)

    def stop_pcap(self) -> str:
        path = ""
        if self._raw_writer:
            path = self._raw_writer.close()
            self._raw_writer = None
        return path

    def _compile_bpf(self) -> bool:
        if not self._handle:
            return False
        if not self.bpf:
            # monitor mode: an Ethernet BPF expression would reject every
            # radiotap frame, so an empty filter means "capture all".
            return True
        expr = (self.bpf or "ip or arp or ip6").encode("utf-8")
        if _lib.pcap_compile(self._handle, ctypes.byref(self._bpf_prog), expr, 1, PCAP_NETMASK_UNKNOWN) != 0:
            self.last_error = (_lib.pcap_geterr(self._handle) or b"").decode("utf-8", "replace")
            return False
        if _lib.pcap_setfilter(self._handle, ctypes.byref(self._bpf_prog)) != 0:
            self.last_error = (_lib.pcap_geterr(self._handle) or b"").decode("utf-8", "replace")
            _lib.pcap_freecode(ctypes.byref(self._bpf_prog))
            return False
        return True

    def _open_rfmon(self, device: str, errbuf: ctypes.Array) -> Optional[int]:
        """Open an adapter in 802.11 monitor mode via pcap_create/activate."""
        if not hasattr(_lib, "pcap_set_rfmon") or not hasattr(_lib, "pcap_can_set_rfmon"):
            self.last_error = "wpcap build lacks monitor-mode support"
            return None
        handle = _lib.pcap_create(device.encode("utf-8"), errbuf)
        if not handle:
            self.last_error = errbuf.value.decode("utf-8", "replace") or "pcap_create failed"
            return None
        try:
            _lib.pcap_set_snaplen(handle, self.snaplen)
            _lib.pcap_set_promisc(handle, 1 if self.promisc else 0)
            _lib.pcap_set_timeout(handle, self.timeout_ms)
            _lib.pcap_set_buffer_size(handle, int(self.buffermb) * 1024 * 1024)
            can = _lib.pcap_can_set_rfmon(handle)
            if can <= 0:
                self.last_error = ("adapter does not support monitor mode "
                                   "(use a monitor-mode capable Wi-Fi adapter, "
                                   "e.g. Atheros/MediaTek/RTL8812AU)")
                _lib.pcap_close(handle)
                return None
            rc = _lib.pcap_set_rfmon(handle, 1)
            if rc != 0:
                self.last_error = (_lib.pcap_geterr(handle) or b"").decode("utf-8", "replace") \
                                  or "pcap_set_rfmon failed"
                _lib.pcap_close(handle)
                return None
            rc = _lib.pcap_activate(handle)
            if rc < 0:
                self.last_error = (_lib.pcap_geterr(handle) or b"").decode("utf-8", "replace") \
                                  or f"pcap_activate failed ({rc})"
                _lib.pcap_close(handle)
                return None
            if rc > 0:
                # warning (e.g. rfmon enabled but promiscuous unsupported)
                self.last_error = (_lib.pcap_geterr(handle) or b"").decode("utf-8", "replace")
            return handle
        except Exception as exc:
            self.last_error = str(exc)
            try:
                _lib.pcap_close(handle)
            except Exception:
                pass
            return None

    @property
    def datalink(self) -> int:
        if self._handle and _lib is not None:
            try:
                return int(_lib.pcap_datalink(self._handle))
            except Exception:
                return -1
        return -1

    def send_raw(self, raw: bytes) -> bool:
        """Transmit a raw frame on this capture handle (monitor mode)."""
        if self._handle is None or _lib is None or not raw:
            return False
        try:
            buf = (ctypes.c_ubyte * len(raw)).from_buffer_copy(raw)
            return _lib.pcap_sendpacket(self._handle, buf, len(raw)) == 0
        except Exception:
            return False

    def start(self) -> bool:
        if self.running:
            return True
        if _lib is None:
            self.last_error = "wpcap/libpcap not available"
            return False
        device = _resolve_device(self.iface_key)
        if not device:
            self.last_error = f"no pcap device matched {self.iface_key!r}"
            return False
        self._device = device
        errbuf = ctypes.create_string_buffer(PCAP_ERRBUF_SIZE)
        if self.rfmon:
            handle = self._open_rfmon(device, errbuf)
        else:
            flags = PCAP_OPENFLAG_PROMISCUOUS if self.promisc else 0
            handle = _lib.pcap_open_live(device.encode("utf-8"), self.snaplen, flags,
                                         self.timeout_ms, errbuf)
        if not handle:
            if not self.last_error:
                self.last_error = errbuf.value.decode("utf-8", "replace") or "pcap_open_live failed"
            return False
        self._handle = handle
        if not self._compile_bpf():
            _lib.pcap_close(handle)
            self._handle = None
            return False
        # increase kernel buffer
        try:
            _lib.pcap_setnonblock(handle, 0, errbuf)  # blocking mode
        except Exception:
            pass

        self._stop.clear()
        self.stats = NativeStats(started=time.time())
        self._thread = threading.Thread(target=self._run, name="native-capture", daemon=True)
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop.set()
        t = self._thread
        if t and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=3.0)
        if t and t.is_alive():
            # The reader is still inside pcap_next_ex. Closing the handle from
            # here would be a use-after-free in the capture thread, so drop our
            # reference (the loop exits once it returns) and let a reaper join
            # the thread before it frees anything.
            handle, self._handle = self._handle, None
            writer, self._raw_writer = self._raw_writer, None
            try:
                prog = _bpf_program.from_buffer_copy(self._bpf_prog)
            except Exception:
                prog = None
            threading.Thread(target=self._reap,
                             args=(t, handle, prog, writer),
                             name="native-reaper", daemon=True).start()
            return
        self._thread = None
        self._close_handle()

    def _close_handle(self) -> None:
        handle, self._handle = self._handle, None
        if handle:
            try:
                _lib.pcap_close(handle)
            except Exception:
                pass
        try:
            _lib.pcap_freecode(ctypes.byref(self._bpf_prog))
        except Exception:
            pass
        writer, self._raw_writer = self._raw_writer, None
        if writer:
            try:
                writer.close()
            except Exception:
                pass

    def _reap(self, thread: threading.Thread, handle: Any,
              prog: Optional["_bpf_program"], writer: Any) -> None:
        """Free resources only after the capture thread has fully unwound."""
        try:
            thread.join()
        except Exception:
            pass
        if handle:
            try:
                _lib.pcap_close(handle)
            except Exception:
                pass
        if prog is not None:
            try:
                _lib.pcap_freecode(ctypes.byref(prog))
            except Exception:
                pass
        if writer:
            try:
                writer.close()
            except Exception:
                pass

    def _run(self) -> None:
        """Main capture loop.

        The callback and pcap writer are looked up on every packet: both can be
        attached or detached while capture is already running (the GUI starts
        a pcap file after the engine is live), and caching them here silently
        dropped every frame written after ``start_pcap``.
        """
        pkthdr_ptr = ctypes.POINTER(_pcap_pkthdr)()
        data_ptr = ctypes.POINTER(ctypes.c_ubyte)()
        consecutive_errors = 0
        while not self._stop.is_set():
            handle = self._handle
            if not handle:
                break
            rc = _lib.pcap_next_ex(handle, ctypes.byref(pkthdr_ptr), ctypes.byref(data_ptr))
            if rc == 1:
                consecutive_errors = 0
                hdr = pkthdr_ptr.contents
                caplen = hdr.caplen
                raw = ctypes.string_at(data_ptr, caplen)
                ts = hdr.ts.tv_sec + hdr.ts.tv_usec / 1_000_000.0
                self.stats.packets += 1
                self.stats.bytes += caplen
                self.stats.last_ts = ts
                cb = self._callback
                if cb:
                    try:
                        cb(raw, ts)
                    except Exception:
                        pass
                writer = self._raw_writer
                if writer:
                    try:
                        writer.write(raw, ts)
                    except Exception:
                        pass
            elif rc == 0:
                # timeout — continue
                continue
            elif rc == -1:
                try:
                    self.last_error = (_lib.pcap_geterr(handle) or b"").decode("utf-8", "replace")
                except Exception:
                    self.last_error = "pcap_next_ex failed"
                self.stats.drops += 1
                consecutive_errors += 1
                if consecutive_errors >= 8:
                    # A dead handle would otherwise spin here forever.
                    break
                time.sleep(0.05)
            elif rc == -2:
                # EOF (offline capture)
                break
        # loop exit
        self.stats.last_ts = time.time()

    def set_bpf(self, expr: str) -> None:
        self.bpf = expr or "ip or arp or ip6"
        if self._handle:
            # recompile on next start; live recompile needs pcap_freecode + compile + setfilter
            try:
                _lib.pcap_freecode(ctypes.byref(self._bpf_prog))
            except Exception:
                pass
            self._compile_bpf()

    def snapshot(self) -> dict:
        return {
            "packets": self.stats.packets,
            "bytes": self.stats.bytes,
            "drops": self.stats.drops,
            "running": self.running,
            "device": self._device,
            "uptime": time.time() - self.stats.started,
        }


__all__ = [
    "available", "device_list", "NativeCapture", "RawPcapWriter", "NativeStats",
]