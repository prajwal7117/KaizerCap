"""Capture: a Wireshark-style packet list with fields and bytes."""

from __future__ import annotations

import os
import tkinter as tk
from collections import deque
from tkinter import filedialog, ttk
from typing import Any

from ... import util
from ...core import dissect as dissect_mod
from .. import theme
from .. import widgets as w
from .base import View, dim


PROTO_FILTERS = [
    ("all", "All"), ("tcp", "TCP"), ("udp", "UDP"), ("http", "HTTP"),
    ("tls", "TLS"), ("dns", "DNS"), ("arp", "ARP"), ("icmp", "ICMP"),
]


class CaptureView(View):
    key = "capture"
    nav_label = "Capture"
    nav_icon = "capture"
    title = "Capture"
    subtitle = ("Live packets with a display filter, a field tree and the raw "
                "bytes. Traffic is sampled under load so forwarding never stalls.")

    def build(self) -> None:
        self._buffer: deque[dict[str, Any]] = deque(maxlen=8000)
        self._pending: deque[dict[str, Any]] = deque(maxlen=4000)
        self._by_index: dict[int, dict[str, Any]] = {}
        self._expr = ""
        self._filter = dissect_mod.Filter("")
        self._proto = "all"
        self._selection = 0
        self._autoscroll = True

        self.start_btn = self.add_action("Start", self._toggle_capture,
                                         icon="play", kind="accent")
        self.add_action("Save pcap", self._save, icon="save")
        self.add_action("Clear", self._clear, icon="trash")

        bar = self.toolbar()
        self.segmented = w.Segmented(bar, PROTO_FILTERS, self._set_proto)
        self.segmented.pack(side="left")
        self.expr_var = tk.StringVar()
        entry = tk.Entry(bar, textvariable=self.expr_var, bg=theme.INPUT,
                         fg=theme.TEXT, insertbackground=theme.GREEN,
                         relief="flat", bd=0, highlightthickness=1,
                         highlightbackground=theme.BORDER_SOFT,
                         highlightcolor=theme.GREEN, font=theme.mono_font(self, 9),
                         width=30)
        entry.pack(side="left", padx=(10, 4), ipady=4)
        entry.bind("<Return>", lambda e: self._apply_expr())
        tk.Label(bar, text="ip.addr==x  tcp.port==80  http  len>1000",
                 bg=theme.BG, fg=theme.MUTED, font=theme.FONT_UI_XS
                 ).pack(side="left", padx=(0, 8))
        w.Button(bar, "Apply", self._apply_expr, kind="default", bg=theme.BG,
                 padx=8, pady=3).pack(side="left")
        self.count_label = dim(bar, "0 shown")
        self.count_label.pack(side="right")

        split = tk.PanedWindow(self.body, orient="vertical", bg=theme.BG,
                               sashwidth=6, sashrelief="flat", bd=0)
        split.pack(fill="both", expand=True)

        top = tk.Frame(split, bg=theme.BG)
        split.add(top, stretch="always", minsize=240, height=460)

        tag_colors = {k.lower(): v for k, v in theme.PROTO_COLORS.items()}
        self.table = w.DataTable(
            top,
            columns=[
                ("no", "#", 62),
                ("time", "Time", 94),
                ("src", "Source", 150),
                ("dst", "Destination", 150),
                ("proto", "Proto", 64),
                ("len", "Len", 54),
                ("info", "Info", 360),
            ],
            height=18, max_rows=4000, tag_colors=tag_colors,
            on_select=self._selected,
            on_activate=self._open_json,
            context_provider=self._context,
            empty_text="no packets yet - press Start or let autopilot run",
        )
        self.table.pack(fill="both", expand=True)

        bottom = tk.Frame(split, bg=theme.PANEL)
        split.add(bottom, stretch="always", minsize=160, height=250)
        notebook = ttk.Notebook(bottom)
        notebook.pack(fill="both", expand=True)
        fields_tab = tk.Frame(notebook, bg=theme.PANEL)
        bytes_tab = tk.Frame(notebook, bg=theme.PANEL)
        notebook.add(fields_tab, text="Fields")
        notebook.add(bytes_tab, text="Bytes")
        self.detail = w.DetailTree(fields_tab)
        self.detail.pack(fill="both", expand=True)
        self.hex = w.HexView(bytes_tab)
        self.hex.pack(fill="both", expand=True)

        self._sync_buttons()

    # -- capture lifecycle -------------------------------------------------- #
    def _toggle_capture(self) -> None:
        cap = self.session.capture
        if cap and cap.running:
            self.session.stop_capture()
            self.toast("capture stopped", "info")
        else:
            if not self.session.info:
                self.session.autodetect()
            ok = self.session.start_capture()
            self.toast("capture started" if ok else
                       "capture failed - Npcap and Administrator are required",
                       "good" if ok else "error")
        self._sync_buttons()

    def _sync_buttons(self) -> None:
        running = bool(self.session.capture and self.session.capture.running)
        self.start_btn.set_text("Stop" if running else "Start")
        self.start_btn.set_icon("stop" if running else "play")
        self.start_btn.set_kind("danger" if running else "accent")

    # -- ingestion ---------------------------------------------------------- #
    def feed(self, kind: str, data: Any, ts: float | None = None) -> None:
        if kind != "packet" or not isinstance(data, dict):
            return
        idx = data.get("index")
        self._buffer.append(data)
        if isinstance(idx, int):
            self._by_index[idx] = data
            if len(self._by_index) > 20000:
                for old in sorted(self._by_index)[:5000]:
                    self._by_index.pop(old, None)
        if self.visible:
            self._pending.append(data)

    def _insert(self, info: dict[str, Any]) -> None:
        idx = info.get("index", 0)
        iid = str(idx)
        proto = str(info.get("proto") or "OTHER")
        values = (
            idx,
            info.get("time") or "",
            info.get("src") or "-",
            info.get("dst") or "-",
            proto,
            info.get("length", 0),
            info.get("summary") or "",
        )
        self.table.add_row(iid, values, tags=(proto.lower(),),
                           sort={"no": idx, "len": info.get("length", 0),
                                 "time": info.get("ts", 0)})

    def _matches(self, info: dict[str, Any]) -> bool:
        if not self._proto_match(info):
            return False
        return self._filter.match(info)

    def _proto_match(self, info: dict[str, Any]) -> bool:
        if self._proto == "all":
            return True
        proto = str(info.get("proto", "")).upper()
        if self._proto in ("http",):
            return proto == "HTTP"
        if self._proto in ("tls", "https"):
            return proto in ("TLS", "HTTPS")
        if self._proto == "tcp":
            return proto == "TCP"
        if self._proto == "udp":
            return proto == "UDP"
        return proto == self._proto.upper()

    def poll(self) -> None:
        if self.visible:
            self._flush()
        self._sync_buttons()

    def _flush(self) -> None:
        shipped = 0
        while self._pending and shipped < 250:
            info = self._pending.popleft()
            if self._matches(info):
                self._insert(info)
                shipped += 1
        if shipped:
            self._update_count()
            if self._autoscroll:
                self.table.scroll_to_end()

    def _update_count(self) -> None:
        captured = self.session.capture.stats.packets if self.session.capture else len(self._buffer)
        self.count_label.configure(
            text=f"{self.table.row_count():,} shown · {captured:,} captured")

    # -- filters ------------------------------------------------------------ #
    def _set_proto(self, key: str) -> None:
        self._proto = key
        self._apply_expr()

    def _apply_expr(self) -> None:
        self._expr = self.expr_var.get().strip()
        self._filter = dissect_mod.Filter(self._expr)
        self._rebuild()

    def search_text(self, text: str) -> None:
        self.expr_var.set(text or "")
        self._apply_expr()

    def _rebuild(self) -> None:
        self.table.clear()
        shown = 0
        for info in self._buffer:
            if self._matches(info):
                self._insert(info)
                shown += 1
                if shown >= 4000:
                    break
        self._update_count()
        if self._autoscroll:
            self.table.scroll_to_end()

    # -- selection ---------------------------------------------------------- #
    def _selected(self, iid: str) -> None:
        try:
            idx = int(iid)
        except (TypeError, ValueError):
            return
        self._selection = idx
        info = self.session.inspect_packet(idx) if self.session else None
        if not info:
            info = self._by_index.get(idx) or {}
        self.detail.load(info)
        self.hex.load(info)

    def _open_json(self, iid: str) -> None:
        try:
            idx = int(iid)
        except (TypeError, ValueError):
            return
        info = self.session.inspect_packet(idx) or self._by_index.get(idx) or {}
        w.JsonModal(self, f"Packet {idx}", info)

    def _filter_for(self, field: str) -> None:
        info = self._by_index.get(self._selection) or {}
        value = info.get(field)
        if not value:
            self.toast("select a packet first", "warn")
            return
        expr = f"ip.src=={value}" if field == "src" else f"ip.dst=={value}"
        self.expr_var.set(expr)
        self._apply_expr()

    def _context(self, iid: str) -> list[Any]:
        try:
            idx = int(iid)
        except (TypeError, ValueError):
            return []
        info = self._by_index.get(idx) or {}
        return [
            ("Inspect fields", lambda: self._open_json(iid)),
            ("Filter this source", lambda: self._filter_for("src")),
            ("Filter this destination", lambda: self._filter_for("dst")),
            "-",
            ("Copy summary", lambda: self._copy(info.get("summary") or "")),
            ("Copy bytes", lambda: self._copy(info.get("raw_hex") or "")),
            ("Clear filter", self._clear_filter),
        ]

    def _clear_filter(self) -> None:
        self.expr_var.set("")
        self._proto = "all"
        self.segmented.set("all")
        self._apply_expr()

    def _copy(self, text: str) -> None:
        try:
            self.clipboard_clear()
            self.clipboard_append(text or "")
            self.toast("copied", "good")
        except Exception:
            pass

    # -- file actions ------------------------------------------------------- #
    def _save(self) -> None:
        path = filedialog.asksaveasfilename(
            parent=self.winfo_toplevel(), title="Save capture",
            defaultextension=".pcap", initialfile="kaizercap-capture.pcap",
            filetypes=[("pcap", "*.pcap"), ("All files", "*.*")],
        )
        if not path:
            return
        ok, message = self.session.export_pcap(path)
        self.toast(f"saved {os.path.basename(path)}" if ok else message,
                   "good" if ok else "error")

    def _clear(self) -> None:
        self.table.clear()
        self.detail.clear()
        self.hex.clear()
        self._buffer.clear()
        self._pending.clear()
        self._by_index.clear()
        self.session.clear_packets()
        self._update_count()
        self.toast("capture list cleared", "good")

    def on_show(self) -> None:
        super().on_show()
        self._rebuild()
        self._sync_buttons()
