"""Capture engine: dual-mode — native Npcap (fast) + scapy AsyncSniffer (fallback).

Native mode uses ctypes pcap_next_ex loop with wire.parse for byte-level decisions.
Scapy mode used when native unavailable or for full dissection.

Both expose the same callback interface; Session uses _on_raw_frame for native,
_on_packet for scapy.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from .. import util
from .events import EventBus, K
from . import wire
from .nativecap import NativeCapture, RawPcapWriter, available as native_available


@dataclass
class CaptureStats:
    packets: int = 0
    bytes: int = 0
    dropped: int = 0
    started: float = 0.0
    last_packet: float = 0.0
    errors: int = 0
    native: bool = False


class CaptureEngine:
    """Dual-mode capture engine.

    If native_available() and running as admin, uses NativeCapture (ctypes).
    Otherwise falls back to scapy AsyncSniffer.
    """

    def __init__(self, iface_key: str, bus: EventBus | None = None):
        self.iface_key = iface_key
        self.bus = bus
        self.stats = CaptureStats()
        self.rate = util.RateMeter()

        # native
        self._native: Optional[NativeCapture] = None
        self._on_raw: Callable[[bytes, float], None] | None = None

        # scapy fallback
        self._sniffer: Any = None
        self._on_packet: Callable[[Any], None] | None = None

        self._writer: Any = None
        self._raw_writer: Optional[RawPcapWriter] = None
        self._pcap_path: str = ""
        self._running = False
        self.bpf = "ip or arp or ip6"
        self._filter_expr = ""
        self._mode = "auto"  # "auto" | "native" | "scapy"

    # -- configuration ---------------------------------------------------- #
    def set_callback(self, fn: Callable[[Any], None]) -> None:
        """Scapy packet callback (fallback mode)."""
        self._on_packet = fn

    def set_raw_callback(self, fn: Callable[[bytes, float], None]) -> None:
        """Native raw frame callback (bytes, timestamp)."""
        self._on_raw = fn

    def set_mode(self, mode: str) -> None:
        """Force mode: 'auto', 'native', 'scapy'."""
        self._mode = mode

    def set_bpf(self, expression: str) -> None:
        self.bpf = expression or "ip or arp or ip6"
        if self._native:
            self._native.set_bpf(self.bpf)

    def set_display_filter(self, expression: str) -> None:
        self._filter_expr = expression

    def start_pcap(self, path: str) -> tuple[bool, str]:
        """Start pcap writing, using the writer that matches the live engine."""
        try:
            os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
        except OSError as exc:
            return False, f"cannot create capture folder: {exc}"
        if self._running:
            # Use the engine that is actually running, not one that merely
            # could run: a native writer attached to a scapy capture (or the
            # reverse) records zero packets.
            native_mode = bool(self.stats.native)
        else:
            native_mode = (self._mode != "scapy" and native_available()
                           and util.is_admin())
        self.stop_pcap()
        if native_mode:
            try:
                self._raw_writer = RawPcapWriter(path)
                self._pcap_path = path
                return True, path
            except Exception as exc:
                # Falling back to a scapy writer here would silently record
                # nothing, because native mode never calls _handle_scapy.
                return False, f"pcap writer failed: {exc}"
        # scapy writer
        try:
            from scapy.utils import PcapWriter
            self._writer = PcapWriter(path, append=False, sync=True)
            self._pcap_path = path
            return True, path
        except Exception as exc:
            return False, str(exc)

    def stop_pcap(self) -> str:
        path = self._pcap_path
        if self._raw_writer:
            try:
                self._raw_writer.close()
            except Exception:
                pass
            self._raw_writer = None
        if self._writer:
            try:
                self._writer.close()
            except Exception:
                pass
            self._writer = None
        self._pcap_path = ""
        return path

    # -- lifecycle -------------------------------------------------------- #
    @property
    def running(self) -> bool:
        return self._running

    def start(self) -> bool:
        if self._running:
            return True

        use_native = (self._mode != "scapy" and native_available() and util.is_admin())
        self.stats = CaptureStats(started=time.time(), native=use_native)

        if use_native:
            self._native = NativeCapture(
                iface_key=self.iface_key,
                bpf=self.bpf,
                snaplen=65536,
                buffermb=16,
                timeout_ms=10,
            )
            self._native.set_callback(self._handle_raw)
            ok = self._native.start()
            if ok:
                self._running = True
                if self.bus:
                    self.bus.log(f"native capture started on {self.iface_key} (bpf: {self.bpf})", "info")
                    self.bus.emit(K.STATE, {"running": True, "what": "capture", "mode": "native"})
                return True
            # native failed — fall back to scapy
            if self.bus:
                self.bus.log(f"native capture failed: {self._native.last_error}; falling back to scapy", "warn")
            self._native = None
            use_native = False
            if self._raw_writer is not None:
                # A raw writer opened while the engine was expected to be
                # native would never be fed by the scapy path. Reopen the same
                # file with the scapy writer so recording is not silently lost.
                old_path = self._pcap_path
                try:
                    self._raw_writer.close()
                except Exception:
                    pass
                self._raw_writer = None
                if old_path:
                    try:
                        from scapy.utils import PcapWriter
                        self._writer = PcapWriter(old_path, append=False, sync=True)
                    except Exception:
                        self._pcap_path = ""

        # scapy fallback
        try:
            from scapy.sendrecv import AsyncSniffer
        except Exception as exc:
            if self.bus:
                self.bus.log(f"capture unavailable: {exc}", "error")
            return False
        self.stats.native = False
        try:
            self._sniffer = AsyncSniffer(
                iface=self.iface_key,
                filter=self.bpf or None,
                prn=self._handle_scapy,
                store=False,
                quiet=True,
            )
            self._sniffer.start()
        except Exception as exc:
            if self.bus:
                self.bus.log(f"failed to start capture on {self.iface_key}: {exc}", "error")
            self._sniffer = None
            return False

        self._running = True
        if self.bus:
            self.bus.log(f"scapy capture started on {self.iface_key} (bpf: {self.bpf})", "info")
            self.bus.emit(K.STATE, {"running": True, "what": "capture", "mode": "scapy"})
        return True

    def stop(self) -> None:
        if self._native:
            self._native.stop()
            self._native = None
        sniffer = self._sniffer
        self._sniffer = None
        if sniffer is not None:
            try:
                sniffer.stop()
            except Exception:
                pass
        self._running = False
        if self._raw_writer or self._writer:
            # Finalise any recording so the pcap header is flushed and the
            # file is not left truncated.
            self.stop_pcap()
        if self.bus:
            self.bus.emit(K.STATE, {"running": False, "what": "capture"})
            self.bus.log(f"capture stopped ({self.stats.packets} packets, "
                         f"{util.human_bytes(self.stats.bytes)})", "info")

    def restart(self, bpf: str | None = None) -> bool:
        self.stop()
        if bpf is not None:
            self.set_bpf(bpf)
        return self.start()

    # -- native raw path -------------------------------------------------- #
    def _handle_raw(self, raw: bytes, ts: float) -> None:
        """Native capture callback — raw bytes + timestamp."""
        size = len(raw)
        self.stats.packets += 1
        self.stats.bytes += size
        self.stats.last_packet = ts
        self.rate.update(self.stats.packets, self.stats.bytes)

        if self._raw_writer:
            try:
                self._raw_writer.write(raw, ts)
            except Exception:
                self.stats.errors += 1

        cb = self._on_raw
        if cb is not None:
            try:
                cb(raw, ts)
            except Exception:
                self.stats.errors += 1

    # -- scapy fallback path --------------------------------------------- #
    def _handle_scapy(self, pkt: Any) -> None:
        """Scapy capture callback — full packet object."""
        try:
            size = len(bytes(pkt))
        except Exception:
            size = 0
        self.stats.packets += 1
        self.stats.bytes += size
        self.stats.last_packet = time.time()
        self.rate.update(self.stats.packets, self.stats.bytes)

        if self._writer:
            try:
                self._writer.write(pkt)
            except Exception:
                self.stats.errors += 1

        cb = self._on_packet
        if cb is not None:
            try:
                cb(pkt)
            except Exception:
                self.stats.errors += 1

    def snapshot(self) -> dict[str, Any]:
        return {
            "packets": self.stats.packets,
            "bytes": self.stats.bytes,
            "pps": round(self.rate.rate_pps, 1),
            "bps": round(self.rate.rate_bps, 1),
            "running": self._running,
            "errors": self.stats.errors,
            "pcap": self._pcap_path,
            "mode": "native" if self.stats.native else "scapy",
        }


# -- convenience: parse scapy packet to wire.Frame for unified handling --
def scapy_to_frame(pkt: Any) -> Optional[wire.Frame]:
    """Convert a scapy packet to wire.Frame for consistent processing."""
    try:
        return wire.parse(bytes(pkt))
    except Exception:
        return None


__all__ = ["CaptureEngine", "CaptureStats", "scapy_to_frame"]