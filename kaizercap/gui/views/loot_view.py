"""Loot: credentials harvested from cleartext protocols."""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import filedialog
from typing import Any

from .. import theme
from .. import widgets as w
from .base import View, apply_filter, dim


class LootView(View):
    key = "loot"
    nav_label = "Loot"
    nav_icon = "key"
    title = "Loot"
    subtitle = ("Credentials pulled out of HTTP forms, Basic and Digest auth, FTP, "
                "POP3, IMAP, SMTP, Telnet, IRC, SNMP and NTLM traffic.")

    def build(self) -> None:
        self._rows: dict[str, dict[str, Any]] = {}
        self._query = ""
        self._selection = ""

        self.add_action("Export", self._export, icon="download")
        self.add_action("Clear", self._clear, icon="trash")
        self.add_action("Copy", self._copy_selected, icon="copy")

        bar = self.toolbar()
        self.search = w.SearchEntry(bar, "search credentials ...", width=30,
                                    on_change=self._set_query)
        self.search.pack(side="left")
        self.count_label = dim(bar, "0 credentials")
        self.count_label.pack(side="right")

        summary = tk.Frame(self.body, bg=theme.BG)
        summary.pack(fill="x", pady=(0, 8))
        self._chips: dict[str, tk.Label] = {}
        for key, caption, color in (
            ("total", "Credentials", theme.ORANGE),
            ("high", "High confidence", theme.GREEN),
            ("hosts", "Source hosts", theme.TEXT),
            ("protos", "Protocols", theme.CYAN),
        ):
            box = tk.Frame(summary, bg=theme.BG)
            box.pack(side="left", padx=(0, 24))
            tk.Label(box, text=caption.upper(), bg=theme.BG, fg=theme.MUTED,
                     font=("Segoe UI Semibold", 7)).pack(anchor="w")
            value = tk.Label(box, text="0", bg=theme.BG, fg=color,
                             font=theme.FONT_BOLD)
            value.pack(anchor="w")
            self._chips[key] = value

        self.table = w.DataTable(
            self.body,
            columns=[
                ("time", "Time", 94),
                ("proto", "Proto", 96),
                ("src", "Source", 140),
                ("dst", "Destination", 140),
                ("user", "Username", 150),
                ("pass", "Password", 150),
                ("extra", "Extra", 240),
                ("conf", "Conf", 64),
            ],
            height=18,
            on_select=self._selected,
            on_activate=self._inspect,
            context_provider=self._context,
            empty_text="no credentials yet - they appear the moment one crosses the wire",
        )
        self.table.pack(fill="both", expand=True)

        detail = tk.Frame(self.body, bg=theme.PANEL)
        detail.pack(fill="x", pady=(8, 0))
        self.raw = tk.Text(detail, bg=theme.BG_DEEP, fg=theme.TEXT_DIM,
                           relief="flat", bd=0, height=5, wrap="none",
                           font=theme.mono_font(self, 9), padx=10, pady=6)
        self.raw.pack(fill="x", padx=1, pady=1)
        self.raw.configure(state="disabled")

    # -- data -------------------------------------------------------------- #
    def on_show(self) -> None:
        super().on_show()
        self.reload()

    def reload(self) -> None:
        rows = [c.to_dict() for c in self.session.harvester.all()]
        self._rows = {r.get("key") or str(i): r for i, r in enumerate(rows)}
        for iid in list(self.table.ids()):
            if iid not in self._rows:
                self.table.remove_row(iid)
        for key, row in self._rows.items():
            self._render(key, row)
        self._update_counts()
        self._apply_filter()

    def feed(self, kind: str, data: Any, ts: float | None = None) -> None:
        if kind != "cred" or not isinstance(data, dict):
            return
        key = data.get("key") or f"{data.get('proto')}|{data.get('src')}|{data.get('time')}"
        self._rows[key] = data
        self._render(key, data)
        self._update_counts()
        if not self._matches(data):
            if self.table.tree.exists(key):
                self.table.tree.detach(key)
        elif key not in set(self.table.tree.get_children()):
            self.table.tree.reattach(key, "", "end")

    def _render(self, key: str, data: dict[str, Any]) -> None:
        values = (
            data.get("time") or "",
            (data.get("proto") or "").upper(),
            data.get("src") or "-",
            data.get("dst") or "-",
            data.get("username") or "-",
            data.get("password") or "-",
            data.get("extra") or "-",
            (data.get("confidence") or "-").upper(),
        )
        conf = str(data.get("confidence", "")).lower()
        tags = ("high",) if conf == "high" else (("medium",) if conf == "medium" else ("low",))
        self.table.add_row(key, values, tags=tags,
                           sort={"time": data.get("ts", 0), "proto": data.get("proto", "")})

    def _matches(self, data: dict[str, Any]) -> bool:
        if not self._query:
            return True
        blob = " ".join(str(data.get(k, "")) for k in
                        ("proto", "src", "dst", "username", "password", "extra",
                         "raw", "confidence"))
        return self._query in blob.lower()

    def _apply_filter(self) -> None:
        apply_filter(self.table, lambda iid, values: self._matches(self._rows.get(iid, {})))

    def _set_query(self, text: str) -> None:
        self._query = (text or "").lower().strip()
        self._apply_filter()

    def search_text(self, text: str) -> None:
        self.search.set(text or "")
        self._set_query(text or "")

    def _update_counts(self) -> None:
        rows = list(self._rows.values())
        high = sum(1 for r in rows if str(r.get("confidence", "")).lower() == "high")
        hosts = {str(r.get("src")) for r in rows if r.get("src")}
        protos = {str(r.get("proto")) for r in rows if r.get("proto")}
        for key, value in (("total", len(rows)), ("high", high),
                           ("hosts", len(hosts)), ("protos", len(protos))):
            self._chips[key].configure(text=str(value))
        self.count_label.configure(text=f"{len(rows)} credential(s)")

    # -- selection --------------------------------------------------------- #
    def _selected(self, iid: str) -> None:
        self._selection = iid
        data = self._rows.get(iid) or {}
        raw = data.get("raw") or "(no raw payload captured)"
        self.raw.configure(state="normal")
        self.raw.delete("1.0", "end")
        self.raw.insert("1.0", raw)
        self.raw.configure(state="disabled")

    def _inspect(self, iid: str) -> None:
        data = self._rows.get(iid) or {}
        w.JsonModal(self, f"Credential {data.get('proto', '')}", data)

    # -- actions ----------------------------------------------------------- #
    def _copy_selected(self) -> None:
        data = self._rows.get(self._selection) or {}
        if not data:
            self.toast("select a credential first", "warn")
            return
        blob = f"{data.get('username', '')}:{data.get('password', '')}".strip(":")
        self._copy(blob)

    def _copy(self, text: str) -> None:
        try:
            self.clipboard_clear()
            self.clipboard_append(text or "")
            self.toast("copied", "good")
        except Exception:
            pass

    def _clear(self) -> None:
        self.session.harvester.clear()
        self._rows.clear()
        self.table.clear()
        self.raw.configure(state="normal")
        self.raw.delete("1.0", "end")
        self.raw.configure(state="disabled")
        self._update_counts()
        self.toast("credentials cleared", "good")

    def _export(self) -> None:
        path = filedialog.asksaveasfilename(
            parent=self.winfo_toplevel(), title="Export credentials",
            defaultextension=".txt", initialfile="kaizercap-credentials.txt",
            filetypes=[("Text", "*.txt"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(self.session.harvester.export_text())
            self.toast(f"exported {os.path.basename(path)}", "good")
        except Exception as exc:
            self.toast(f"export failed: {exc}", "error")

    def _context(self, iid: str) -> list[Any]:
        data = self._rows.get(iid) or {}
        return [
            ("Copy user:pass", lambda: self._copy(
                f"{data.get('username', '')}:{data.get('password', '')}".strip(":"))),
            ("Copy username", lambda: self._copy(data.get("username") or "")),
            ("Copy password", lambda: self._copy(data.get("password") or "")),
            ("Copy raw", lambda: self._copy(data.get("raw") or "")),
            "-",
            ("Inspect JSON", lambda: self._inspect(iid)),
        ]

    def poll(self) -> None:
        if self.visible:
            self._update_counts()
