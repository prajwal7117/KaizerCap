"""Web: what the people on the wire are looking at."""

from __future__ import annotations

import os
import tkinter as tk
import webbrowser
from tkinter import filedialog, ttk
from typing import Any

from ... import util
from .. import theme
from .. import widgets as w
from .base import View, apply_filter, dim, label


TYPES = [("all", "All"), ("HTTP", "HTTP"), ("HTTPS", "HTTPS"), ("DNS", "DNS")]


class WebView(View):
    key = "web"
    nav_label = "Web"
    nav_icon = "web"
    title = "Web activity"
    subtitle = ("Cleartext URLs, page titles and HTTP requests, HTTPS server names "
                "from the TLS handshake, and every DNS lookup - all passive.")

    def build(self) -> None:
        self._rows: dict[str, dict[str, Any]] = {}
        self._type = "all"
        self._query = ""
        self._device = ""
        self._selection = ""

        self.add_action("Export CSV", self._export, icon="download")
        self.add_action("Clear", self._clear, icon="trash")
        self.add_action("Open", self._open_selected, icon="external")

        bar = self.toolbar()
        self.segmented = w.Segmented(bar, TYPES, self._set_type)
        self.segmented.pack(side="left")
        self.search = w.SearchEntry(bar, "filter host, title or path ...",
                                    width=30, on_change=self._set_query)
        self.search.pack(side="left", padx=(10, 0))

        self.device_var = tk.StringVar(value="All devices")
        self.device_combo = ttk.Combobox(
            bar, textvariable=self.device_var, state="readonly", width=17,
            values=["All devices"],
        )
        self.device_combo.pack(side="left", padx=(8, 0))
        self.device_combo.bind("<<ComboboxSelected>>", self._on_device)

        self.count_label = dim(bar, "0 sessions")
        self.count_label.pack(side="right")

        self._build_redirect_bar()

        summary = tk.Frame(self.body, bg=theme.BG)
        summary.pack(fill="x", pady=(0, 8))
        self._chips: dict[str, tk.Label] = {}
        for key, caption, color in (
            ("HTTP", "HTTP", theme.GREEN),
            ("HTTPS", "HTTPS", theme.CYAN),
            ("DNS", "DNS", theme.PURPLE),
            ("clients", "Clients", theme.TEXT),
        ):
            box = tk.Frame(summary, bg=theme.BG)
            box.pack(side="left", padx=(0, 22))
            tk.Label(box, text=caption.upper(), bg=theme.BG, fg=theme.MUTED,
                     font=("Segoe UI Semibold", 7)).pack(anchor="w")
            value = tk.Label(box, text="0", bg=theme.BG, fg=color,
                             font=theme.FONT_BOLD)
            value.pack(anchor="w")
            self._chips[key] = value

        self.table = w.DataTable(
            self.body,
            columns=[
                ("time", "Time", 86),
                ("client", "Client", 126),
                ("proto", "Type", 68),
                ("host", "Host", 230),
                ("title", "Title / path", 300),
                ("status", "Status", 58),
                ("hits", "Hits", 52),
                ("bytes", "Bytes", 72),
            ],
            height=20,
            on_select=self._selected,
            on_activate=self._open_iid,
            context_provider=self._context,
            empty_text="no web activity yet - waiting for intercepted traffic",
        )
        self.table.pack(fill="both", expand=True)

        detail = tk.Frame(self.body, bg=theme.PANEL)
        detail.pack(fill="x", pady=(8, 0))
        inner = tk.Frame(detail, bg=theme.PANEL)
        inner.pack(fill="x", padx=12, pady=8)
        self.detail_url = tk.Label(inner, text="Select a session to see the full URL",
                                   bg=theme.PANEL, fg=theme.TEXT_DIM,
                                   font=theme.mono_font(self, 9), anchor="w",
                                   justify="left", wraplength=1200)
        self.detail_url.pack(fill="x")
        self.detail_meta = tk.Label(inner, text="", bg=theme.PANEL, fg=theme.MUTED,
                                    font=theme.FONT_UI_XS, anchor="w",
                                    justify="left", wraplength=1200)
        self.detail_meta.pack(fill="x", pady=(2, 0))

    # -- redirect ---------------------------------------------------------- #
    def _build_redirect_bar(self) -> None:
        box = tk.Frame(self.body, bg=theme.PANEL, highlightthickness=1,
                       highlightbackground=theme.BORDER_SOFT, bd=0)
        box.pack(fill="x", pady=(0, 8))
        inner = tk.Frame(box, bg=theme.PANEL)
        inner.pack(fill="x", padx=12, pady=(8, 9))

        head = tk.Frame(inner, bg=theme.PANEL)
        head.pack(fill="x")
        tk.Label(head, text="REDIRECT EVERY CONNECTED DEVICE TO", bg=theme.PANEL,
                 fg=theme.MUTED, font=("Segoe UI Semibold", 7)
                 ).pack(side="left")
        self.redirect_state = tk.Label(
            head, text="off - every page stays on its original site",
            bg=theme.PANEL, fg=theme.MUTED, font=theme.FONT_UI_XS)
        self.redirect_state.pack(side="right")

        row = tk.Frame(inner, bg=theme.PANEL)
        row.pack(fill="x", pady=(5, 0))
        w.Icon(row, "link", 18, theme.GREEN, theme.PANEL, width=2.0
               ).pack(side="left", padx=(0, 7))
        wrap = tk.Frame(row, bg=theme.INPUT, highlightthickness=1,
                        highlightbackground=theme.BORDER_SOFT, bd=0)
        wrap.pack(side="left", fill="x", expand=True)
        self._redirect_hint = True
        self._redirect_placeholder = ("https://example.com/    every device's next "
                                      "page view lands here")
        self.redirect_var = tk.StringVar()
        self.redirect_entry = tk.Entry(
            wrap, textvariable=self.redirect_var, bg=theme.INPUT, fg=theme.MUTED,
            insertbackground=theme.GREEN, relief="flat", bd=0,
            font=theme.mono_font(self, 9))
        self.redirect_entry.pack(fill="x", padx=9, pady=5)
        self.redirect_entry.insert(0, self._redirect_placeholder)
        self.redirect_entry.bind("<Return>", lambda e: self.apply_redirect())
        self.redirect_entry.bind("<FocusIn>", self._redirect_focus_in)
        self.redirect_entry.bind("<FocusOut>", self._redirect_focus_out)

        self.redirect_btn = w.Button(row, "Redirect all", self.apply_redirect,
                                     kind="accent", padx=11, pady=5,
                                     icon="arrow_right", icon_size=14)
        self.redirect_btn.pack(side="left", padx=(8, 0))
        self.redirect_stop = w.Button(row, "Stop", self.stop_redirect,
                                      kind="danger", padx=12, pady=5)
        self.redirect_stop.pack(side="left", padx=(6, 0))
        self.redirect_stop.set_enabled(False)

    def _redirect_focus_in(self, _event: Any = None) -> None:
        self.redirect_entry.master.configure(highlightbackground=theme.GREEN)
        if self._redirect_hint:
            self.redirect_entry.delete(0, "end")
            self.redirect_entry.configure(fg=theme.TEXT)
            self._redirect_hint = False

    def _redirect_focus_out(self, _event: Any = None) -> None:
        self.redirect_entry.master.configure(highlightbackground=theme.BORDER_SOFT)
        if not self.redirect_entry.get().strip():
            self._redirect_hint = True
            self.redirect_entry.delete(0, "end")
            self.redirect_entry.insert(0, self._redirect_placeholder)
            self.redirect_entry.configure(fg=theme.MUTED)

    def _redirect_value(self) -> str:
        return "" if self._redirect_hint else self.redirect_entry.get().strip()

    def _set_redirect_value(self, url: str) -> None:
        self.redirect_entry.delete(0, "end")
        if url:
            self._redirect_hint = False
            self.redirect_entry.insert(0, url)
            self.redirect_entry.configure(fg=theme.TEXT)
        else:
            self._redirect_hint = True
            self.redirect_entry.insert(0, self._redirect_placeholder)
            self.redirect_entry.configure(fg=theme.MUTED)

    def apply_redirect(self) -> None:
        url = self._redirect_value()
        if not url:
            self.toast("enter the URL devices should be sent to", "warn")
            self.redirect_entry.focus_set()
            return
        ok, msg = self.session.set_redirect(url)
        if not ok:
            self.toast(msg, "error")
            return
        self.refresh_redirect()
        self._arm_interception()
        self.toast(msg, "good")

    def stop_redirect(self) -> None:
        self.session.set_redirect("")
        self._set_redirect_value("")
        self.refresh_redirect()
        self.toast("redirect stopped", "info")

    def _arm_interception(self) -> None:
        """The URL is the only input; interception and discovery are automatic."""
        if not util.is_admin():
            self.toast("URL armed - click Elevate to push it to devices", "warn")
            return
        app = self.winfo_toplevel()
        auto = getattr(app, "autopilot", None)
        if auto is not None:
            try:
                auto.set_intercept(True)
            except Exception:
                pass

    def refresh_redirect(self) -> None:
        try:
            st = self.session.redirect_status()
        except Exception:
            st = {}
        active = bool(st.get("active"))
        https = st.get("https") or {}
        if active and https.get("active"):
            suffix = (f"   ·  https MITM on ({https.get('hits', 0)} redirected, "
                      f"clients see a cert warning)")
        elif active:
            reason = https.get("last_error") or "unavailable"
            suffix = f"   ·  https not intercepted ({reason})"
        else:
            suffix = ""
        if active:
            self.redirect_state.configure(
                text=f"armed -> {st.get('url', '')}   "
                     f"{st.get('hits', 0)} page view(s) redirected{suffix}",
                fg=theme.GREEN)
            self.redirect_btn.set_text("Update")
            self.redirect_stop.set_enabled(True)
            if not self._redirect_value():
                self._set_redirect_value(st.get("url", ""))
        else:
            self.redirect_state.configure(
                text="off - every page stays on its original site",
                fg=theme.MUTED)
            self.redirect_btn.set_text("Redirect all")
            self.redirect_stop.set_enabled(False)

    # -- data -------------------------------------------------------------- #
    def on_show(self) -> None:
        super().on_show()
        self.reload()
        self.refresh_redirect()
        self._refresh_devices()

    def reload(self) -> None:
        rows = self.session.web.snapshot()
        self._rows = {r["key"]: r for r in rows}
        for iid in list(self.table.ids()):
            if iid not in self._rows:
                self.table.remove_row(iid)
        for row in rows:
            self._render(row)
        self._update_counts()
        self._apply_filter()
        self._refresh_devices()

    def feed(self, kind: str, data: Any, ts: float | None = None) -> None:
        if kind != "web" or not isinstance(data, dict):
            return
        key = data.get("key") or f"{data.get('client')}|{data.get('host')}"
        if not key:
            return
        self._rows[key] = data
        self._render(data)
        self._update_counts()
        ips = tuple(sorted({str(r.get("client")) for r in self._rows.values()
                            if r.get("client")}))
        if ips != getattr(self, "_device_ips", ()):
            self._device_ips = ips
            self._refresh_devices()
        if not self._matches(data):
            if self.table.tree.exists(key):
                self.table.tree.detach(key)
        elif key not in set(self.table.tree.get_children()):
            self.table.tree.reattach(key, "", "end")

    def _render(self, data: dict[str, Any]) -> None:
        key = data.get("key", "")
        if not key:
            return
        title = data.get("title") or data.get("path") or "-"
        status = data.get("status") or "-"
        values = (
            data.get("time") or "",
            data.get("client") or "-",
            data.get("proto") or "-",
            data.get("host") or data.get("server") or "-",
            title,
            status,
            data.get("hits", 1),
            util.human_bytes(data.get("nbytes", 0)),
        )
        proto = str(data.get("proto", "")).lower()
        sort = {"time": data.get("last", data.get("ts", 0)),
                "hits": data.get("hits", 0), "bytes": data.get("nbytes", 0)}
        self.table.add_row(key, values, tags=(proto,) if proto else (), sort=sort)

    def _update_counts(self) -> None:
        counts = {"HTTP": 0, "HTTPS": 0, "DNS": 0, "clients": 0}
        clients: set[str] = set()
        for row in self._rows.values():
            proto = str(row.get("proto", "")).upper()
            if proto in counts:
                counts[proto] += 1
            if row.get("client"):
                clients.add(str(row["client"]))
        counts["clients"] = len(clients)
        for key, widget in self._chips.items():
            widget.configure(text=str(counts.get(key, 0)))
        self.count_label.configure(text=f"{len(self._rows)} session(s)")

    def _refresh_devices(self) -> None:
        clients = {str(r.get("client")) for r in self._rows.values() if r.get("client")}
        try:
            clients |= {h.ip for h in self.session.table.all() if not h.is_self}
        except Exception:
            pass
        ips = sorted(clients)
        values = ["All devices"] + ips
        current = tuple(self.device_combo.cget("values") or ())
        if tuple(values) != current:
            self.device_combo.configure(values=values)
        choice = self.device_var.get()
        if choice not in values:
            self.device_var.set("All devices")
            self._device = ""

    def _on_device(self, _event: Any = None) -> None:
        value = self.device_var.get()
        self._device = "" if value.startswith("All devices") else value
        self._apply_filter()

    def _matches(self, data: dict[str, Any]) -> bool:
        proto = str(data.get("proto", "")).upper()
        if self._type != "all" and proto != self._type:
            return False
        if self._device and str(data.get("client", "")) != self._device:
            return False
        if self._query:
            blob = " ".join(str(data.get(k, "")) for k in
                            ("client", "host", "server", "title", "path", "url",
                             "method", "proto"))
            if self._query not in blob.lower():
                return False
        return True

    def _apply_filter(self) -> None:
        apply_filter(self.table, lambda iid, values: self._matches(self._rows.get(iid, {})))

    # -- filters ----------------------------------------------------------- #
    def _set_type(self, key: str) -> None:
        self._type = key
        self._apply_filter()

    def _set_query(self, text: str) -> None:
        self._query = (text or "").lower().strip()
        self._apply_filter()

    def search_text(self, text: str) -> None:
        self.search.set(text or "")
        self._set_query(text or "")

    # -- selection --------------------------------------------------------- #
    def _selected(self, iid: str) -> None:
        self._selection = iid
        data = self._rows.get(iid) or {}
        url = data.get("url") or ""
        self.detail_url.configure(text=url or "(no URL)")
        bits = [f"client {data.get('client', '-')}",
                f"type {data.get('proto', '-')}"]
        if data.get("method"):
            bits.append(f"method {data['method']}")
        if data.get("status"):
            bits.append(f"status {data['status']}")
        if data.get("content_type"):
            bits.append(data["content_type"])
        if data.get("hits"):
            bits.append(f"{data['hits']} hit(s)")
        if data.get("nbytes"):
            bits.append(util.human_bytes(data["nbytes"]))
        self.detail_meta.configure(text="  ·  ".join(bits))
        if data.get("user_agent"):
            self.detail_meta.configure(text=self.detail_meta.cget("text") +
                                       f"\n{data['user_agent']}")

    # -- actions ----------------------------------------------------------- #
    def _open_iid(self, iid: str) -> None:
        data = self._rows.get(iid) or {}
        url = data.get("url") or ""
        if url.startswith(("http://", "https://")):
            webbrowser.open(url)
        else:
            self.toast("this row has no browsable URL", "warn")

    def _open_selected(self) -> None:
        if not self._selection:
            self.toast("select a session first", "warn")
            return
        self._open_iid(self._selection)

    def _clear(self) -> None:
        self.session.web.clear()
        self._rows.clear()
        self.table.clear()
        self._update_counts()
        self.detail_url.configure(text="Select a session to see the full URL")
        self.detail_meta.configure(text="")
        self.toast("web activity cleared", "good")

    def _export(self) -> None:
        path = filedialog.asksaveasfilename(
            parent=self.winfo_toplevel(), title="Export web activity",
            defaultextension=".csv", initialfile="kaizercap-web.csv",
            filetypes=[("CSV", "*.csv"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            import csv
            rows = self.session.web.snapshot()
            with open(path, "w", newline="", encoding="utf-8") as fh:
                writer = csv.writer(fh)
                writer.writerow(["time", "client", "type", "host", "path", "url",
                                 "title", "status", "hits", "bytes", "user_agent"])
                for r in rows:
                    writer.writerow([r.get("time", ""), r.get("client", ""),
                                     r.get("proto", ""), r.get("host", ""),
                                     r.get("path", ""), r.get("url", ""),
                                     r.get("title", ""), r.get("status", ""),
                                     r.get("hits", 0), r.get("nbytes", 0),
                                     r.get("user_agent", "")])
            self.toast(f"exported {os.path.basename(path)}", "good")
        except Exception as exc:
            self.toast(f"export failed: {exc}", "error")

    def _copy(self, text: str) -> None:
        try:
            self.clipboard_clear()
            self.clipboard_append(text or "")
            self.toast("copied", "good")
        except Exception:
            pass

    def _context(self, iid: str) -> list[Any]:
        data = self._rows.get(iid) or {}
        return [
            ("Open in browser", lambda: self._open_iid(iid)),
            ("Copy URL", lambda: self._copy(data.get("url") or "")),
            ("Copy host", lambda: self._copy(data.get("host") or "")),
            "-",
            ("Inspect JSON", lambda: w.JsonModal(self, f"Web session {iid}", data)),
        ]

    def poll(self) -> None:
        if self.visible:
            self._update_counts()
            self.refresh_redirect()
