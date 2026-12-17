"""Recon: active port scanning and service identification."""

from __future__ import annotations

import socket
import tkinter as tk
from typing import Any

from ... import util
from .. import theme
from .. import widgets as w
from .base import View, apply_filter, dim


class ReconView(View):
    key = "recon"
    nav_label = "Recon"
    nav_icon = "radar"
    title = "Recon"
    subtitle = ("Connect scans work everywhere; SYN scans use Npcap and leave no "
                "handshake. Results are attached to the device in the LAN table.")

    def build(self) -> None:
        self._results: dict[str, dict[str, Any]] = {}
        self._scanned: set[str] = set()
        self._query = ""

        self.scan_btn = self.add_action("Scan host", self._scan, icon="target",
                                        kind="accent")
        self.add_action("Scan all", self._scan_all, icon="radar")
        self.add_action("Clear", self._clear, icon="trash")

        bar = self.toolbar()
        tk.Label(bar, text="TARGET", bg=theme.BG, fg=theme.MUTED,
                 font=("Segoe UI Semibold", 7)).pack(side="left", padx=(0, 6))
        self.target_var = tk.StringVar()
        target = tk.Entry(bar, textvariable=self.target_var, bg=theme.INPUT,
                          fg=theme.TEXT, insertbackground=theme.GREEN,
                          relief="flat", bd=0, highlightthickness=1,
                          highlightbackground=theme.BORDER_SOFT,
                          highlightcolor=theme.GREEN, font=theme.FONT_UI_SM,
                          width=20)
        target.pack(side="left", ipady=4)
        tk.Label(bar, text="PORTS", bg=theme.BG, fg=theme.MUTED,
                 font=("Segoe UI Semibold", 7)).pack(side="left", padx=(12, 6))
        self.ports_var = tk.StringVar(value="top100")
        ports = tk.Entry(bar, textvariable=self.ports_var, bg=theme.INPUT,
                         fg=theme.TEXT, insertbackground=theme.GREEN,
                         relief="flat", bd=0, highlightthickness=1,
                         highlightbackground=theme.BORDER_SOFT,
                         highlightcolor=theme.GREEN, font=theme.FONT_UI_SM,
                         width=18)
        ports.pack(side="left", ipady=4)
        tk.Label(bar, text="top100 · 80,443 · 1-1024 · all", bg=theme.BG,
                 fg=theme.MUTED, font=theme.FONT_UI_XS).pack(side="left", padx=8)
        target.bind("<Return>", lambda e: self._scan())
        ports.bind("<Return>", lambda e: self._scan())
        w.Button(bar, "SYN", self._syn_scan, kind="default", bg=theme.BG,
                 padx=8, pady=3).pack(side="left", padx=(2, 0))

        summary = tk.Frame(self.body, bg=theme.BG)
        summary.pack(fill="x", pady=(0, 8))
        self._chips: dict[str, tk.Label] = {}
        for key, caption, color in (
            ("open", "Open ports", theme.GREEN),
            ("hosts", "Hosts scanned", theme.TEXT),
            ("services", "Services", theme.CYAN),
            ("high", "Interesting", theme.ORANGE),
        ):
            box = tk.Frame(summary, bg=theme.BG)
            box.pack(side="left", padx=(0, 24))
            tk.Label(box, text=caption.upper(), bg=theme.BG, fg=theme.MUTED,
                     font=("Segoe UI Semibold", 7)).pack(anchor="w")
            value = tk.Label(box, text="0", bg=theme.BG, fg=color,
                             font=theme.FONT_BOLD)
            value.pack(anchor="w")
            self._chips[key] = value

        self.search = w.SearchEntry(self.body, "filter results ...", width=30,
                                    on_change=self._set_query)
        self.search.pack(anchor="w", pady=(0, 6))

        self.table = w.DataTable(
            self.body,
            columns=[
                ("host", "Host", 132),
                ("port", "Port", 70),
                ("state", "State", 72),
                ("service", "Service", 132),
                ("banner", "Banner / notes", 380),
                ("latency", "Latency", 76),
            ],
            height=22,
            context_provider=self._context,
            empty_text="no scan results yet - enter a device and press Scan host",
        )
        self.table.pack(fill="both", expand=True)

        self.status_label = dim(self.body, "")
        self.status_label.pack(anchor="w", pady=(6, 0))

    # -- actions ------------------------------------------------------------ #
    def prefill(self, host: str, autostart: bool = True) -> None:
        self.target_var.set(host or "")
        if autostart and host:
            self.after(50, self._scan)

    def _resolve(self, text: str) -> str:
        text = (text or "").strip()
        if util.is_valid_ipv4(text):
            return text
        try:
            return socket.gethostbyname(text)
        except Exception:
            return ""

    def _scan(self) -> None:
        host = self._resolve(self.target_var.get())
        if not host:
            self.toast("enter an IPv4 address or resolvable hostname", "warn")
            return
        self.target_var.set(host)
        self.session.scan_ports(host, self.ports_var.get().strip() or "top100")
        self._scanned.add(host)
        self._update_chips()
        self.toast(f"connect scan on {host}", "info")

    def _syn_scan(self) -> None:
        host = self._resolve(self.target_var.get())
        if not host:
            self.toast("enter an IPv4 address or resolvable hostname", "warn")
            return
        if not util.is_admin():
            self.toast("SYN scan needs Administrator and Npcap", "error")
            return
        self.target_var.set(host)
        self.session.syn_scan_host(host, self.ports_var.get().strip() or "top100")
        self._scanned.add(host)
        self.toast(f"SYN scan on {host}", "info")

    def _scan_all(self) -> None:
        hosts = [h.ip for h in self.session.table.all()
                 if h.mac and not h.is_self and not h.is_gateway]
        if not hosts:
            self.toast("no devices discovered yet", "warn")
            return
        hosts = hosts[:24]
        spec = self.ports_var.get().strip() or "top100"
        for host in hosts:
            self.session.scan_ports(host, spec)
            self._scanned.add(host)
        self._update_chips()
        self.toast(f"scanning {len(hosts)} device(s)", "info")

    def _clear(self) -> None:
        self._results.clear()
        self._scanned.clear()
        self.table.clear()
        self.session.scan_results.clear()
        for host in self.session.table.all():
            host.open_ports = []
        self._update_chips()
        self.toast("scan results cleared", "good")

    # -- data --------------------------------------------------------------- #
    def on_show(self) -> None:
        super().on_show()
        for host, rows in self.session.scan_results.items():
            self._scanned.add(host)
            for row in rows:
                self._store(row)
        self._update_chips()

    def feed(self, kind: str, data: Any, ts: float | None = None) -> None:
        if kind != "scan" or not isinstance(data, dict):
            return
        self._store(data)
        self._update_chips()

    def _store(self, row: dict[str, Any]) -> None:
        host = str(row.get("host", ""))
        port = row.get("port", 0)
        key = f"{host}:{port}"
        self._results[key] = row
        self._scanned.add(host)
        values = (
            host, port, row.get("state") or "-",
            row.get("service") or "-",
            (row.get("banner") or "-")[:120],
            f"{row.get('latency_ms', 0)} ms" if row.get("latency_ms") is not None else "-",
        )
        state = str(row.get("state", "")).lower()
        self.table.add_row(key, values,
                           tags=("open",) if state == "open" else ("closed",),
                           sort={"host": host, "port": port})
        if self._query and not self._matches(row):
            self.table.tree.detach(key)
        else:
            self.table.scroll_to_end()

    def _matches(self, row: dict[str, Any]) -> bool:
        if not self._query:
            return True
        blob = " ".join(str(row.get(k, "")) for k in
                        ("host", "port", "state", "service", "banner"))
        return self._query in blob.lower()

    def _set_query(self, text: str) -> None:
        self._query = (text or "").lower().strip()
        apply_filter(self.table,
                     lambda iid, values: self._matches(self._results.get(iid, {})))

    def search_text(self, text: str) -> None:
        self.search.set(text or "")
        self._set_query(text or "")

    def _update_chips(self) -> None:
        open_count = sum(1 for r in self._results.values()
                         if str(r.get("state", "")).lower() == "open")
        services = {str(r.get("service")) for r in self._results.values()
                    if r.get("service")}
        interesting = sum(1 for r in self._results.values()
                          if int(r.get("port", 0) or 0) in
                          (21, 22, 23, 139, 445, 3389, 5900, 3306, 5432, 6379, 27017))
        self._chips["open"].configure(text=str(open_count))
        self._chips["hosts"].configure(text=str(len(self._scanned)))
        self._chips["services"].configure(text=str(len(services)))
        self._chips["high"].configure(text=str(interesting))
        self.status_label.configure(
            text=f"{len(self._results)} result(s) · {len(self._scanned)} host(s) scanned")

    # -- context ------------------------------------------------------------ #
    def _context(self, iid: str) -> list[Any]:
        row = self._results.get(iid) or {}
        host = row.get("host", "")
        return [
            ("Rescan this host", lambda: (self.target_var.set(host), self._scan())),
            ("Open in LAN", lambda: self.app.show_view("lan")),
            ("Copy banner", lambda: self._copy(row.get("banner") or "")),
            ("Copy host:port", lambda: self._copy(iid)),
            "-",
            ("Inspect JSON", lambda: w.JsonModal(self, f"Port {iid}", row)),
        ]

    def _copy(self, text: str) -> None:
        try:
            self.clipboard_clear()
            self.clipboard_append(text or "")
            self.toast("copied", "good")
        except Exception:
            pass

    def poll(self) -> None:
        if self.visible:
            self._update_chips()
