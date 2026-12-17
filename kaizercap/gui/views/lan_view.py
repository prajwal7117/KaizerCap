"""LAN: the live host table, target selection and per-device actions."""

from __future__ import annotations

import tkinter as tk
from typing import Any

from ... import util
from .. import theme
from .. import widgets as w
from .base import View, apply_filter, dim, fmt_ago, label


class LanView(View):
    key = "lan"
    nav_label = "LAN"
    nav_icon = "lan"
    title = "LAN"
    subtitle = ("Devices found by the automatic ARP sweep and by passive traffic. "
                "Select one or more and intercept them, or open a device to scan it.")

    def build(self) -> None:
        self._hosts: dict[str, dict[str, Any]] = {}
        self._targets: set[str] = set()
        self._selection = ""

        self.select_all_btn = self.add_action("Select all", self._select_all,
                                              icon="check")
        self.discover_btn = self.add_action("Discover", self._discover,
                                            icon="radar")
        self.intercept_btn = self.add_action("Intercept", self._intercept,
                                             icon="shield", kind="accent")
        self.stop_btn = self.add_action("Stop", self._stop, icon="stop",
                                        kind="danger")
        self.stop_btn.set_enabled(False)
        if not util.is_admin():
            self.add_action("Elevate", self.app.elevate, icon="power",
                            kind="warn")

        bar = self.toolbar()
        self.search = w.SearchEntry(bar, "search devices ...", width=30,
                                    on_change=self._filter)
        self.search.pack(side="left")
        self.count_label = dim(bar, "0 devices")
        self.count_label.pack(side="right")
        self.gateway_label = dim(bar, "")
        self.gateway_label.pack(side="right", padx=(0, 16))

        split = tk.PanedWindow(self.body, orient="horizontal", bg=theme.BG,
                               sashwidth=6, sashrelief="flat", bd=0,
                               showhandle=False)
        split.pack(fill="both", expand=True)

        left = tk.Frame(split, bg=theme.BG)
        split.add(left, stretch="always", minsize=620, width=1000)

        self.table = w.DataTable(
            left,
            columns=[
                ("ip", "IP", 122),
                ("mac", "MAC", 142),
                ("alias", "Alias", 100),
                ("hostname", "Hostname", 150),
                ("vendor", "Vendor", 150),
                ("os", "OS guess", 150),
                ("ports", "Open ports", 110),
                ("packets", "Packets", 66),
                ("idle", "Idle", 56),
            ],
            height=24, multi=True,
            on_select=self._selected,
            on_activate=self._scan_host,
            context_provider=self._context,
            empty_text="no devices yet - the automatic sweep is starting",
        )
        self.table.pack(fill="both", expand=True)

        right = tk.Frame(split, bg=theme.PANEL, width=330)
        split.add(right, stretch="never", minsize=300, width=330)
        self._build_detail(right)

    # -- detail panel ------------------------------------------------------ #
    def _build_detail(self, parent: tk.Misc) -> None:
        head = tk.Frame(parent, bg=theme.PANEL)
        head.pack(fill="x", padx=14, pady=(12, 4))
        self.detail_ip = label(head, "No device selected", fg=theme.TEXT,
                               font=theme.FONT_H1, bg=theme.PANEL)
        self.detail_ip.pack(anchor="w")
        self.detail_flags = label(head, "", fg=theme.GREEN,
                                  font=theme.FONT_UI_XS, bg=theme.PANEL)
        self.detail_flags.pack(anchor="w")

        body = tk.Frame(parent, bg=theme.PANEL)
        body.pack(fill="both", expand=True, padx=14, pady=(8, 8))

        self._kv: dict[str, w.KV] = {}
        for key, caption in (
            ("mac", "MAC"), ("vendor", "Vendor"), ("hostname", "Hostname"),
            ("alias", "Alias"), ("os", "OS guess"), ("ports", "Open ports"),
            ("packets", "Packets"), ("bytes", "Traffic"),
            ("first", "First seen"), ("last", "Last seen"),
            ("notes", "Notes"),
        ):
            row = w.KV(body, caption, "-", bg=theme.PANEL, label_width=11)
            row.pack(fill="x", pady=1)
            self._kv[key] = row

        w.Divider(body)

        actions = tk.Frame(parent, bg=theme.PANEL)
        actions.pack(fill="x", padx=14, pady=(0, 8))
        w.Button(actions, "Set alias", self._alias_selected, kind="default",
                 bg=theme.PANEL, padx=8, pady=4).pack(fill="x", pady=(0, 5))
        w.Button(actions, "Scan ports", self._scan_selected, kind="default",
                 bg=theme.PANEL, padx=8, pady=4).pack(fill="x", pady=(0, 5))
        w.Button(actions, "Intercept selected", self._intercept_selected,
                 kind="accent", bg=theme.PANEL, padx=8, pady=4
                 ).pack(fill="x", pady=(0, 5))
        w.Button(actions, "Copy address", self._copy_selected, kind="ghost",
                 bg=theme.PANEL, padx=8, pady=4).pack(fill="x")

    # -- data -------------------------------------------------------------- #
    def on_show(self) -> None:
        super().on_show()
        self.reload()
        self._sync_buttons()

    def reload(self) -> None:
        rows = [h.to_dict() for h in self.session.table.all()]
        self._hosts = {r["ip"]: r for r in rows}
        self._targets = self._current_targets()
        for row in rows:
            self._render(row)
        self._trim_removed(set(self._hosts))
        self._update_counts()

    def _trim_removed(self, keep: set[str]) -> None:
        for iid in list(self.table.ids()):
            if iid not in keep:
                self.table.remove_row(iid)

    def feed(self, kind: str, data: Any, ts: float | None = None) -> None:
        if kind != "host" or not isinstance(data, dict):
            return
        ip = str(data.get("ip", ""))
        if not ip:
            return
        self._hosts[ip] = data
        self._targets = self._current_targets()
        self._render(data)
        if ip == self._selection:
            self._fill_detail(data)
        self._update_counts()

    def _render(self, data: dict[str, Any]) -> None:
        ip = str(data.get("ip", ""))
        if not ip:
            return
        ports = ",".join(str(p) for p in (data.get("open_ports") or [])) or "-"
        idle = fmt_ago(data.get("idle", 0))
        values = (
            ip,
            data.get("mac") or "-",
            data.get("alias") or "-",
            data.get("hostname") or "-",
            data.get("vendor") or "-",
            data.get("os_guess") or "-",
            ports,
            data.get("packets", 0),
            idle,
        )
        tags = []
        if data.get("is_gateway"):
            tags.append("gw")
        if data.get("is_self"):
            tags.append("self")
        if ip in self._targets:
            tags.append("target")
        sort = {"ip": ip, "packets": data.get("packets", 0),
                "idle": data.get("idle", 0), "ports": ports}
        self.table.add_row(ip, values, tags=tags, sort=sort)

    def _current_targets(self) -> set[str]:
        poi = self.session.poisoner
        try:
            return {t.ip for t in poi.targets} if poi else set()
        except Exception:
            return set()

    def _update_counts(self) -> None:
        count = len(self._hosts)
        spoofed = len(self._targets)
        text = f"{count} device{'s' if count != 1 else ''}"
        if spoofed:
            text += f" · {spoofed} intercepted"
        self.count_label.configure(text=text)
        info = self.session.info
        if info and info.gateway:
            gw = self._hosts.get(info.gateway) or {}
            mac = gw.get("mac") or info.gateway_mac or "unknown"
            self.gateway_label.configure(text=f"gateway {info.gateway}  {mac}")
        else:
            self.gateway_label.configure(text="no gateway detected")

    # -- selection --------------------------------------------------------- #
    def _selected(self, iid: str) -> None:
        self._selection = iid or ""
        data = self._hosts.get(iid)
        if data:
            self._fill_detail(data)

    def _fill_detail(self, data: dict[str, Any]) -> None:
        ip = str(data.get("ip", ""))
        self.detail_ip.configure(text=ip or "No device selected")
        flags = []
        if data.get("is_gateway"):
            flags.append("GATEWAY")
        if data.get("is_self"):
            flags.append("THIS HOST")
        if ip in self._targets:
            flags.append("TARGET")
        if data.get("conflicts"):
            flags.append(f"{data['conflicts']} MAC CONFLICT")
        self.detail_flags.configure(text="  ·  ".join(flags))
        self._kv["mac"].set(data.get("mac") or "-", theme.TEXT)
        self._kv["vendor"].set(data.get("vendor") or "-")
        self._kv["hostname"].set(data.get("hostname") or "-")
        self._kv["alias"].set(data.get("alias") or "-", theme.GREEN)
        self._kv["os"].set(data.get("os_guess") or "-")
        ports = ", ".join(str(p) for p in (data.get("open_ports") or [])) or "-"
        self._kv["ports"].set(ports, theme.CYAN)
        self._kv["packets"].set(f"{data.get('packets', 0):,}")
        self._kv["bytes"].set(util.human_bytes(data.get("bytes", 0)))
        self._kv["first"].set(util.fmt_dt(data.get("first_seen")))
        self._kv["last"].set(f"{fmt_ago(data.get('idle', 0))} ago")
        self._kv["notes"].set(data.get("notes") or "-")

    def _selected_ips(self) -> list[str]:
        ips = [i for i in self.table.selected() if i in self._hosts]
        if not ips and self._selection in self._hosts:
            ips = [self._selection]
        return ips

    # -- filters ----------------------------------------------------------- #
    def _filter(self, text: str) -> None:
        query = (text or "").lower().strip()
        if not query:
            apply_filter(self.table, lambda iid, values: True)
            return
        apply_filter(
            self.table,
            lambda iid, values: query in " ".join(str(v) for v in values).lower(),
        )

    def search_text(self, text: str) -> None:
        self.search.set(text or "")
        self._filter(text or "")

    # -- actions ----------------------------------------------------------- #
    def _discover(self) -> None:
        if not self.session.info:
            self.session.autodetect()
        self.session.scan_hosts(resolve=True)
        self.toast("ARP sweep started", "info")

    def _select_all(self) -> None:
        ids = [iid for iid in self.table.ids() if iid in self._hosts]
        if not ids:
            self.toast("no devices discovered yet", "warn")
            return
        try:
            self.table.tree.selection_set(ids)
        except Exception:
            return
        self._selected(ids[0])
        self.toast(f"selected {len(ids)} device(s)", "good")

    def _intercept(self) -> None:
        ips = self._selected_ips()
        self.app.start_mitm(ips or None)

    def _intercept_selected(self) -> None:
        self._intercept()

    def _stop(self) -> None:
        self.app.stop_mitm()

    def _alias_selected(self) -> None:
        ips = self._selected_ips()
        if not ips:
            self.toast("select a device first", "warn")
            return
        ip = ips[0]
        current = (self._hosts.get(ip) or {}).get("alias", "")
        value = w.PromptDialog.ask(self, "Device alias",
                                   f"Alias for {ip} (blank clears):", current or "")
        if value is None:
            return
        self.session.table.set_alias(ip, value)
        self.toast(f"alias set for {ip}" if value else f"alias cleared for {ip}",
                   "good")

    def _scan_selected(self) -> None:
        ips = self._selected_ips()
        if not ips:
            self.toast("select a device first", "warn")
            return
        self._scan_host(ips[0])

    def _scan_host(self, iid: str) -> None:
        ip = iid
        if not ip:
            ips = self._selected_ips()
            ip = ips[0] if ips else ""
        if not ip:
            return
        recon = self.app.view("recon")
        self.app.show_view("recon")
        if recon is not None and hasattr(recon, "prefill"):
            recon.prefill(ip)

    def _copy_selected(self) -> None:
        ips = self._selected_ips()
        if not ips:
            return
        data = self._hosts.get(ips[0]) or {}
        blob = f"{ips[0]}  {data.get('mac') or ''}".strip()
        try:
            self.clipboard_clear()
            self.clipboard_append(blob)
            self.toast("copied to clipboard", "good")
        except Exception:
            pass

    def _copy(self, text: str) -> None:
        try:
            self.clipboard_clear()
            self.clipboard_append(text)
            self.toast("copied to clipboard", "good")
        except Exception:
            pass

    def _context(self, iid: str) -> list[Any]:
        data = self._hosts.get(iid) or {}
        return [
            ("Set alias ...", lambda: self._alias_for(iid)),
            ("Scan ports", lambda: self._scan_host(iid)),
            ("Intercept this device", lambda: self.app.start_mitm([iid])),
            "-",
            ("Copy IP", lambda: self._copy(iid)),
            ("Copy MAC", lambda: self._copy(data.get("mac") or "")),
            ("Inspect JSON", lambda: w.JsonModal(self, f"Host {iid}", data)),
        ]

    def _alias_for(self, iid: str) -> None:
        self.table.select(iid)
        self._alias_selected()

    # -- polling ----------------------------------------------------------- #
    def poll(self) -> None:
        if not self.visible:
            return
        self._targets = self._current_targets()
        now = time.time()
        for data in list(self._hosts.values()):
            last = data.get("last_seen")
            if last:
                try:
                    data["idle"] = max(0.0, now - float(last))
                except (TypeError, ValueError):
                    pass
            self._render(data)
        self._update_counts()
        self._sync_buttons()
        if self._selection:
            data = self._hosts.get(self._selection)
            if data:
                self._fill_detail(data)

    def _sync_buttons(self) -> None:
        mitm = bool(self.session.poisoner and self.session.poisoner.running)
        capturing = bool(self.session.capture and self.session.capture.running)
        self.intercept_btn.set_text("Intercepting" if mitm else "Intercept")
        self.intercept_btn.set_enabled(not mitm and capturing)
        self.stop_btn.set_enabled(mitm)
        self.discover_btn.set_enabled(bool(self.session.info))
