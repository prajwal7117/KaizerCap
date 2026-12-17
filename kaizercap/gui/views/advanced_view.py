"""Advanced: every knob, export and teardown switch in one place."""

from __future__ import annotations

import os
import platform
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Any

from ... import APP_NAME, __version__, util
from ...core import netinfo
from .. import theme
from .. import widgets as w
from .base import View, dim, field


class AdvancedView(View):
    key = "advanced"
    nav_label = "Advanced"
    nav_icon = "settings"
    title = "Advanced"
    subtitle = ("Interface selection, interception tuning, HTTP rewriting, export "
                "and teardown. The autopilot already runs; these are the overrides.")

    def build(self) -> None:
        scroll = w.ScrollFrame(self.body, bg=theme.BG)
        scroll.pack(fill="both", expand=True)
        inner = scroll.inner
        inner.configure(bg=theme.BG)

        self._ifaces = netinfo.list_ifaces(include_down=False)
        self._kv: dict[str, w.KV] = {}
        self._diag: dict[str, w.KV] = {}
        self._https_kv: dict[str, w.KV] = {}

        self._build_session(inner)
        self._build_interception(inner)
        self._build_ipv6(inner)
        self._build_wifi(inner)
        self._build_http(inner)
        self._build_https(inner)
        self._build_performance(inner)
        self._build_export(inner)
        self._build_diagnostics(inner)
        self._build_danger(inner)

    # -- layout helpers ----------------------------------------------------- #
    def _section(self, parent: tk.Misc, title: str, subtitle: str = "") -> w.Card:
        card = w.Card(parent, title, subtitle, pad=14)
        card.pack(fill="x", pady=(0, 12))
        return card

    def _switch_row(self, parent: tk.Misc, caption: str, variable: tk.BooleanVar,
                    command, hint: str = "") -> tk.Frame:
        row = tk.Frame(parent, bg=theme.PANEL)
        row.pack(fill="x", pady=3)
        w.Switch(row, variable, command, bg=theme.PANEL).pack(side="left")
        text = tk.Frame(row, bg=theme.PANEL)
        text.pack(side="left", padx=(10, 0), fill="x", expand=True)
        tk.Label(text, text=caption, bg=theme.PANEL, fg=theme.TEXT,
                 font=theme.FONT_UI_SM, anchor="w").pack(fill="x")
        if hint:
            tk.Label(text, text=hint, bg=theme.PANEL, fg=theme.MUTED,
                     font=theme.FONT_UI_XS, anchor="w", justify="left").pack(fill="x")
        return row

    def _inline_entry(self, parent: tk.Misc, caption: str,
                      variable: tk.Variable, width: int = 18) -> tk.Frame:
        row = tk.Frame(parent, bg=theme.PANEL)
        row.pack(fill="x", pady=3)
        tk.Label(row, text=caption, bg=theme.PANEL, fg=theme.TEXT_DIM,
                 font=theme.FONT_UI_XS, width=20, anchor="w").pack(side="left")
        entry = tk.Entry(row, textvariable=variable, bg=theme.INPUT, fg=theme.TEXT,
                         insertbackground=theme.GREEN, relief="flat", bd=0,
                         highlightthickness=1,
                         highlightbackground=theme.BORDER_SOFT,
                         highlightcolor=theme.GREEN, font=theme.FONT_UI_SM,
                         width=width)
        entry.pack(side="left", ipady=4)
        return row

    # -- sections ----------------------------------------------------------- #
    def _build_session(self, parent: tk.Misc) -> None:
        card = self._section(parent, "Session interface",
                             "Auto-detected on launch; switch only if you have "
                             "more than one live adapter.")
        names = [i.name for i in self._ifaces]
        current = self.session.info.name if self.session.info else (names[0] if names else "")
        self.iface_var = tk.StringVar(value=current)
        row = tk.Frame(card.body, bg=theme.PANEL)
        row.pack(fill="x")
        self.iface_combo = ttk.Combobox(row, textvariable=self.iface_var,
                                        values=names, state="readonly", width=34)
        self.iface_combo.pack(side="left")
        w.Button(row, "Switch", self._switch_iface, kind="accent", bg=theme.PANEL,
                 padx=9, pady=4).pack(side="left", padx=(8, 0))
        w.Button(row, "Re-detect", self._redetect, kind="default", bg=theme.PANEL,
                 padx=9, pady=4).pack(side="left", padx=(6, 0))

        grid = tk.Frame(card.body, bg=theme.PANEL)
        grid.pack(fill="x", pady=(10, 0))
        for key, caption in (("name", "Adapter"), ("ip", "Address"),
                             ("mac", "MAC"), ("cidr", "Subnet"),
                             ("gateway", "Gateway"), ("gateway_mac", "Gateway MAC"),
                             ("key", "Device key")):
            kv = w.KV(grid, caption, "-", bg=theme.PANEL, label_width=12, mono=True)
            kv.pack(fill="x", pady=1)
            self._kv[key] = kv

    def _build_interception(self, parent: tk.Misc) -> None:
        card = self._section(parent, "Interception",
                             "ARP cache poisoning with userspace L2 forwarding. "
                             "Requires Administrator.")
        self.auto_intercept_var = tk.BooleanVar(value=self.app.autopilot.intercept)
        self._switch_row(card.body, "Automatic interception",
                         self.auto_intercept_var, self._set_auto_intercept,
                         "Keep new devices in the target list as they appear.")
        self.fullduplex_var = tk.BooleanVar(value=True)
        self._switch_row(card.body, "Full duplex", self.fullduplex_var,
                         self._set_fullduplex,
                         "Poison both the victim and the gateway.")
        self.ban_var = tk.BooleanVar(value=False)
        self._switch_row(card.body, "Blackhole (ban)", self.ban_var,
                         self._set_ban,
                         "Do not forward - the victim is cut off.")

        self.interval_var = tk.StringVar(value="1.1")
        self._inline_entry(card.body, "Poison interval (s)", self.interval_var, 10)

        row = tk.Frame(card.body, bg=theme.PANEL)
        row.pack(fill="x", pady=(8, 0))
        w.Button(row, "Start interception", self._start_mitm, kind="accent",
                 bg=theme.PANEL, padx=9, pady=4).pack(side="left")
        w.Button(row, "Stop & restore", self._stop_mitm, kind="danger",
                 bg=theme.PANEL, padx=9, pady=4).pack(side="left", padx=(6, 0))
        self.mitm_state = dim(card.body, "")
        self.mitm_state.pack(anchor="w", pady=(6, 0))

    def _build_ipv6(self, parent: tk.Misc) -> None:
        card = self._section(parent, "IPv6 / NDP",
                             "Neighbor Discovery spoofing for dual-stack MITM. "
                             "Works alongside ARP poisoning; needs an IPv6 address "
                             "on the selected adapter.")
        self.ndp_router_var = tk.StringVar()
        self.ndp_prefix_var = tk.StringVar()
        self._inline_entry(card.body, "Router IPv6", self.ndp_router_var, 34)
        self._inline_entry(card.body, "RA prefix", self.ndp_prefix_var, 34)
        row = tk.Frame(card.body, bg=theme.PANEL)
        row.pack(fill="x", pady=(8, 0))
        w.Button(row, "Start NDP spoofing", self._start_ndp, kind="accent",
                 bg=theme.PANEL, padx=9, pady=4).pack(side="left")
        w.Button(row, "Stop NDP", self._stop_ndp, kind="danger",
                 bg=theme.PANEL, padx=9, pady=4).pack(side="left", padx=(6, 0))
        self.ndp_state = dim(card.body, "")
        self.ndp_state.pack(anchor="w", pady=(6, 0))

    def _build_wifi(self, parent: tk.Misc) -> None:
        card = self._section(parent, "Wi-Fi monitor / deauth",
                             "802.11 injection needs an adapter that supports "
                             "monitor mode. On a hostel or guest network with AP "
                             "isolation, this is the only L2 attack that reaches "
                             "other clients.")
        self.wifi_bssid_var = tk.StringVar()
        self.wifi_client_var = tk.StringVar()
        self.wifi_reason_var = tk.StringVar(value="7")
        self._inline_entry(card.body, "BSSID (AP)", self.wifi_bssid_var, 20)
        self._inline_entry(card.body, "Client MAC (blank = broadcast)",
                           self.wifi_client_var, 20)
        self._inline_entry(card.body, "Reason code", self.wifi_reason_var, 6)
        row = tk.Frame(card.body, bg=theme.PANEL)
        row.pack(fill="x", pady=(8, 0))
        w.Button(row, "Start deauth", self._start_deauth, kind="warn",
                 bg=theme.PANEL, padx=9, pady=4).pack(side="left")
        w.Button(row, "Stop deauth", self._stop_deauth, kind="danger",
                 bg=theme.PANEL, padx=9, pady=4).pack(side="left", padx=(6, 0))
        w.Button(row, "Monitor on/off", self._toggle_monitor, kind="default",
                 bg=theme.PANEL, padx=9, pady=4).pack(side="left", padx=(6, 0))
        self.wifi_state = dim(card.body, "")
        self.wifi_state.pack(anchor="w", pady=(6, 0))

    def _build_http(self, parent: tk.Misc) -> None:
        card = self._section(parent, "HTTP rewriting",
                             "Rewrite responses in flight: inject JavaScript, replace "
                             "text, drop CSP/HSTS so the browser runs it.")
        self.http_enabled_var = tk.BooleanVar(value=False)
        self._switch_row(card.body, "Enable rewriting", self.http_enabled_var,
                         self._set_http_enabled)
        self.inject_var = tk.StringVar()
        self.replace_from_var = tk.StringVar()
        self.replace_to_var = tk.StringVar()
        self._inline_entry(card.body, "Inject JS / URL", self.inject_var, 46)
        self._inline_entry(card.body, "Replace from", self.replace_from_var, 30)
        self._inline_entry(card.body, "Replace with", self.replace_to_var, 30)
        self.strip_var = tk.BooleanVar(value=True)
        self._switch_row(card.body, "Strip CSP / HSTS", self.strip_var,
                         lambda v: None)
        row = tk.Frame(card.body, bg=theme.PANEL)
        row.pack(fill="x", pady=(8, 0))
        w.Button(row, "Apply", self._apply_http, kind="accent", bg=theme.PANEL,
                 padx=9, pady=4).pack(side="left")
        w.Button(row, "Demo payload", self._demo_inject, kind="ghost",
                 bg=theme.PANEL, padx=8, pady=4).pack(side="left", padx=(6, 0))
        self.http_state = dim(card.body, "")
        self.http_state.pack(anchor="w", pady=(6, 0))

    def _build_https(self, parent: tk.Misc) -> None:
        card = self._section(parent, "HTTPS interception",
                             "Decrypt and redirect TLS. The DNS hijack points victims "
                             "at a local CA-backed proxy on :443; clients show a "
                             "certificate warning until the CA is trusted on the device.")
        self.https_on_var = tk.BooleanVar(value=False)
        self._switch_row(card.body, "MITM HTTPS", self.https_on_var, self._set_https,
                         "TLS proxy on :443 plus a companion listener on :80.")
        grid = tk.Frame(card.body, bg=theme.PANEL)
        grid.pack(fill="x", pady=(8, 0))
        for key, caption in (("ca", "CA certificate"), ("ports", "Listeners"),
                             ("stats", "Traffic")):
            kv = w.KV(grid, caption, "-", bg=theme.PANEL, label_width=14, mono=True)
            kv.pack(fill="x", pady=1)
            self._https_kv[key] = kv
        row = tk.Frame(card.body, bg=theme.PANEL)
        row.pack(fill="x", pady=(8, 0))
        w.Button(row, "Open CA folder", self._open_ca, kind="default",
                 bg=theme.PANEL, padx=9, pady=4).pack(side="left")
        w.Button(row, "Copy CA path", self._copy_ca, kind="ghost",
                 bg=theme.PANEL, padx=9, pady=4).pack(side="left", padx=(6, 0))
        w.Button(row, "Trust CA on this PC", self._trust_ca, kind="ghost",
                 bg=theme.PANEL, padx=9, pady=4).pack(side="left", padx=(6, 0))
        self.https_state = dim(card.body, "")
        self.https_state.pack(anchor="w", pady=(6, 0))

    def _set_https(self, value: bool) -> None:
        if value:
            ok, msg = self.session.start_https_mitm(self.session.redirect_url)
            if not ok:
                self.https_on_var.set(False)
                self.toast(msg, "error")
            else:
                self.toast(msg, "good")
        else:
            self.session.stop_https_mitm()
            self.toast("HTTPS interception stopped", "info")
        self._refresh_runtime_states()

    def _open_ca(self) -> None:
        ok, path = self.session.ensure_ca()
        if not ok:
            self.toast(path, "error")
            return
        opener = getattr(os, "startfile", None)
        if opener is None:
            self.toast(path, "warn")
            return
        try:
            opener(os.path.dirname(path))
        except Exception:
            self.toast(path, "warn")

    def _copy_ca(self) -> None:
        ok, path = self.session.ensure_ca()
        if not ok:
            self.toast(path, "error")
            return
        try:
            self.clipboard_clear()
            self.clipboard_append(path)
            self.toast("CA path copied - install it as a trusted root", "good")
        except Exception:
            pass

    def _trust_ca(self) -> None:
        ok, msg = self.session.trust_ca(True)
        self.toast(msg, "good" if ok else "error")
        self._refresh_runtime_states()

    def _build_performance(self, parent: tk.Misc) -> None:
        card = self._section(parent, "Capture & performance",
                             "Tune dissection sampling, memory and rediscovery.")
        self.dissect_var = tk.BooleanVar(value=self.session.dissect_enabled)
        self._switch_row(card.body, "Dissect packets for the UI",
                         self.dissect_var, self._set_dissect,
                         "Turn off on a saturated link to favour forwarding.")
        self.sample_var = tk.StringVar(value=str(self.session.sample_pps))
        self.maxpkts_var = tk.StringVar(value=str(self.session.max_packets))
        self.discover_var = tk.StringVar(value=str(int(self.app.autopilot.discover_every)))
        self._inline_entry(card.body, "Max dissection / s", self.sample_var, 12)
        self._inline_entry(card.body, "Max stored packets", self.maxpkts_var, 12)
        self._inline_entry(card.body, "Rediscover every (s)", self.discover_var, 12)
        w.Button(card.body, "Apply performance settings", self._apply_perf,
                 kind="default", bg=theme.PANEL, padx=9, pady=4
                 ).pack(anchor="w", pady=(8, 0))

    def _build_export(self, parent: tk.Misc) -> None:
        card = self._section(parent, "Export",
                             "Everything leaves as a normal file - no cloud, no lock-in.")
        row = tk.Frame(card.body, bg=theme.PANEL)
        row.pack(fill="x")
        for label, command, icon in (
            ("Save pcap", self._export_pcap, "save"),
            ("HTML report", self._export_report, "file"),
            ("Web CSV", self._export_web, "download"),
            ("Credentials", self._export_creds, "key"),
            ("Session JSON", self._export_session, "database"),
        ):
            w.Button(row, label, command, icon=icon, kind="default",
                     bg=theme.PANEL, padx=9, pady=5
                     ).pack(side="left", padx=(0, 6), pady=2)

    def _build_diagnostics(self, parent: tk.Misc) -> None:
        card = self._section(parent, "Diagnostics",
                             "Live view of the runtime. If capture fails, this is "
                             "where the reason is.")
        for key, caption in (("npcap", "Npcap"), ("admin", "Elevation"),
                             ("scapy", "Scapy"), ("python", "Python"),
                             ("queue", "Event queue"), ("dropped", "Dropped events"),
                             ("uptime", "Session uptime")):
            kv = w.KV(card.body, caption, "-", bg=theme.PANEL, label_width=14)
            kv.pack(fill="x", pady=1)
            self._diag[key] = kv
        row = tk.Frame(card.body, bg=theme.PANEL)
        row.pack(fill="x", pady=(8, 0))
        w.Button(row, "Session snapshot", self._snapshot, kind="ghost",
                 bg=theme.PANEL, padx=8, pady=4).pack(side="left")
        w.Button(row, "Copy diagnostics", self._copy_diag, kind="ghost",
                 bg=theme.PANEL, padx=8, pady=4).pack(side="left", padx=(6, 0))
        w.Button(row, "Install Npcap", self._install_npcap, icon="download",
                 kind="default", bg=theme.PANEL, padx=8, pady=4
                 ).pack(side="left", padx=(6, 0))
        self._npcap_busy = False
        self.npcap_status = dim(card.body, "", wraplength=560, justify="left")
        self.npcap_status.pack(anchor="w", pady=(4, 0))

    def _build_danger(self, parent: tk.Misc) -> None:
        card = self._section(parent, "Teardown",
                             "Restores every ARP cache KaizerCap poisoned.")
        row = tk.Frame(card.body, bg=theme.PANEL)
        row.pack(fill="x")
        w.Button(row, "Stop everything & restore", self._stop_all, kind="warn",
                 bg=theme.PANEL, padx=10, pady=5).pack(side="left")
        w.Button(row, "Shut down KaizerCap", self.app.shutdown, kind="danger",
                 bg=theme.PANEL, padx=10, pady=5).pack(side="left", padx=(8, 0))

    # -- lifecycle ---------------------------------------------------------- #
    def on_show(self) -> None:
        super().on_show()
        self._ifaces = netinfo.list_ifaces(include_down=False)
        names = [i.name for i in self._ifaces]
        self.iface_combo.configure(values=names)
        if self.session.info and self.session.info.name in names:
            self.iface_var.set(self.session.info.name)
        self._sync_controls()
        self._refresh_diag()

    def _sync_controls(self) -> None:
        info = self.session.info
        if info:
            d = info.to_dict()
            for key, kv in self._kv.items():
                kv.set(d.get(key) or "-", theme.GREEN if key in ("ip", "gateway") else None)
        poi = self.session.poisoner
        if poi:
            self.fullduplex_var.set(bool(poi.fullduplex))
            self.ban_var.set(bool(poi.ban))
            self.interval_var.set(str(poi.interval))
        fwd = self.session.forwarder
        if fwd:
            self.http_enabled_var.set(bool(fwd.http.enabled))
            self.inject_var.set(fwd.http.inject_js or "")
            self.replace_from_var.set(fwd.http.replace_text or "")
            self.replace_to_var.set(fwd.http.replace_with or "")
            self.strip_var.set(bool(fwd.http.strip_csp))
            self.http_state.configure(
                text=f"rewriting {'on' if fwd.http.enabled else 'off'} · "
                     f"dns {fwd.dns.mode} · {len(fwd.dns.snapshot())} rule(s)")
        self.auto_intercept_var.set(bool(self.app.autopilot.intercept))
        self.mitm_state.configure(
            text="interception active" if poi and poi.running else "interception off",
            fg=theme.GREEN if poi and poi.running else theme.ORANGE)

        ndp = self.session.ndp_spoofer
        if ndp:
            self.ndp_router_var.set(ndp.router_ip6 or "")
            self.ndp_prefix_var.set(ndp.ra_prefix or "")
        self._refresh_runtime_states()

    def _refresh_runtime_states(self) -> None:
        ndp = self.session.ndp_spoofer
        if ndp:
            detail = ndp.describe()
            self.ndp_state.configure(
                text=(f"NDP {'active' if detail['running'] else 'off'} · "
                      f"us {detail['our_ip6'] or '-'} · "
                      f"router {detail['router_ip6'] or '-'} · "
                      f"{len(detail['targets'])} victim(s)"),
                fg=theme.GREEN if detail["running"] else theme.ORANGE,
            )
        deauth = self.session.wifi_deauther
        if deauth:
            d = deauth.describe()
            mon = self.session.wifi_monitor
            mon_on = bool(mon and mon._running)
            self.wifi_state.configure(
                text=(f"deauth {'active' if d['running'] else 'off'} · "
                      f"{len(d['targets'])} target(s) · "
                      f"monitor {'on' if mon_on else 'off'}"),
                fg=theme.GREEN if d["running"] or mon_on else theme.ORANGE,
            )

        https = self.session.https_status()
        active = bool(https.get("active"))
        self.https_on_var.set(active)
        ca = str(https.get("ca_cert") or "-")
        self._https_kv["ca"].set(ca, theme.TEXT if ca != "-" else None)
        if active:
            self._https_kv["ports"].set(
                f"https {https.get('https_port') or '-'} · "
                f"http {https.get('http_port') or '-'}")
            self._https_kv["stats"].set(
                f"{https.get('hits', 0)} redirected · "
                f"{https.get('observed', 0)} seen · "
                f"{https.get('passed', 0)} passed")
            fw = str(https.get("firewall") or "")
            state_text = "MITM active - trust the CA on the device to drop the warning"
            if fw and not any(k in fw for k in ("added", "present")):
                state_text += f" · firewall: {fw}"
            self.https_state.configure(text=state_text, fg=theme.GREEN)
        elif https.get("ca_available") is False:
            self._https_kv["ports"].set("-")
            self._https_kv["stats"].set("-")
            self.https_state.configure(
                text="the 'cryptography' package is missing (pip install cryptography)",
                fg=theme.RED)
        else:
            self._https_kv["ports"].set("-")
            self._https_kv["stats"].set("-")
            text = "MITM off"
            if https.get("last_error"):
                text += f" · {https['last_error']}"
            self.https_state.configure(text=text, fg=theme.ORANGE)

    def _refresh_diag(self) -> None:
        ok_npcap, npcap_why = util.npcap_available()
        admin = util.is_admin()
        self._diag["npcap"].set("ready" if ok_npcap else "missing - install Npcap",
                                theme.GREEN if ok_npcap else theme.RED)
        if not ok_npcap:
            self._diag["npcap"].set(npcap_why, theme.RED)
        self._diag["admin"].set("administrator" if admin else "standard user",
                                theme.GREEN if admin else theme.ORANGE)
        self._diag["scapy"].set("installed" if util.scapy_available() else "missing",
                                theme.GREEN if util.scapy_available() else theme.RED)
        self._diag["python"].set(platform.python_version())
        bus = self.session.bus
        self._diag["queue"].set(str(bus.qsize()))
        self._diag["dropped"].set(str(bus.dropped),
                                  theme.ORANGE if bus.dropped else None)
        self._diag["uptime"].set(util.fmt_duration(
            time.time() - self.session.stats.started))

    def poll(self) -> None:
        if not self.visible:
            return
        self._refresh_diag()
        self._refresh_runtime_states()

    # -- callbacks ---------------------------------------------------------- #
    def _switch_iface(self) -> None:
        name = self.iface_var.get()
        target = next((i for i in self._ifaces if i.name == name), None)
        if target is None:
            self.toast("choose an interface first", "warn")
            return
        was_running = bool(self.session.capture and self.session.capture.running)
        self.session.set_iface_pref(target.key)
        info = self.session.autodetect(target.key)
        if info and was_running:
            self.session.start_capture()
        self._sync_controls()
        self.toast(f"using {info.name}" if info else "detection failed",
                   "good" if info else "error")

    def _redetect(self) -> None:
        was_running = bool(self.session.capture and self.session.capture.running)
        self.session.set_iface_pref(None)
        info = self.session.autodetect(None)
        if info and was_running:
            self.session.start_capture()
        self._sync_controls()
        self.toast(f"detected {info.name}" if info else "no interface found",
                   "good" if info else "error")

    def _set_auto_intercept(self, value: bool) -> None:
        self.app.set_intercept(bool(value))
        self.toast("automatic interception " + ("on" if value else "off"), "info")

    def _set_fullduplex(self, value: bool) -> None:
        poi = self.session.poisoner
        if poi:
            poi.fullduplex = bool(value)
            poi.oneway = not bool(value)
            self.toast("full duplex " + ("on" if value else "off"), "info")

    def _set_ban(self, value: bool) -> None:
        poi = self.session.poisoner
        if poi:
            poi.ban = bool(value)
            if self.session.forwarder:
                self.session.forwarder.enabled = not bool(value)
            self.toast("blackhole " + ("on" if value else "off"),
                       "warn" if value else "info")

    def _start_mitm(self) -> None:
        try:
            interval = float(self.interval_var.get() or 1.1)
        except ValueError:
            interval = 1.1
        self.app.start_mitm(None, interval=max(0.3, interval))

    def _stop_mitm(self) -> None:
        self.app.stop_mitm()

    def _start_ndp(self) -> None:
        router = self.ndp_router_var.get().strip()
        prefix = self.ndp_prefix_var.get().strip()
        ok, message = self.session.start_ndp(
            None,
            router_ip6=router or None,
            ra_prefix=prefix or None,
        )
        self.toast(message, "good" if ok else "error")
        self._sync_controls()

    def _stop_ndp(self) -> None:
        self.session.stop_ndp()
        self._sync_controls()
        self.toast("NDP spoofing stopped", "info")

    def _start_deauth(self) -> None:
        import re

        bssid = self.wifi_bssid_var.get().strip()
        if not bssid:
            self.toast("enter the AP BSSID first", "warn")
            return
        raw_clients = re.split(r"[,;\s]+", self.wifi_client_var.get().strip())
        clients = [c for c in raw_clients if c] or ["ff:ff:ff:ff:ff:ff"]
        try:
            reason = int(self.wifi_reason_var.get() or 7)
        except ValueError:
            reason = 7
        ok, message = self.session.start_wifi_deauth(clients, bssid, reason)
        self.toast(message, "good" if ok else "error")
        self._sync_controls()

    def _stop_deauth(self) -> None:
        self.session.stop_wifi_deauth()
        self._sync_controls()
        self.toast("Wi-Fi deauth stopped", "info")

    def _toggle_monitor(self) -> None:
        mon = self.session.wifi_monitor
        if mon and mon._running:
            self.session.stop_wifi_monitor()
            self.toast("monitor stopped", "info")
        else:
            ok, message = self.session.start_wifi_monitor()
            self.toast(message, "good" if ok else "error")
        self._sync_controls()

    def _set_http_enabled(self, value: bool) -> None:
        self._apply_http(enabled=bool(value))

    def _apply_http(self, enabled: bool | None = None) -> None:
        fwd = self.session.forwarder
        if not fwd:
            self.toast("wait for interface detection first", "warn")
            return
        on = self.http_enabled_var.get() if enabled is None else bool(enabled)
        self.http_enabled_var.set(on)
        self.session.configure_http(
            on,
            self.inject_var.get().strip(),
            self.replace_from_var.get(),
            self.replace_to_var.get(),
            bool(self.strip_var.get()),
            bool(self.strip_var.get()),
        )
        self._sync_controls()
        self.toast("HTTP rewriting " + ("on" if on else "off"), "info")

    def _demo_inject(self) -> None:
        self.inject_var.set("alert(document.domain)")
        self.http_enabled_var.set(True)
        self._apply_http(enabled=True)

    def _set_dissect(self, value: bool) -> None:
        self.session.dissect_enabled = bool(value)
        self.toast("dissection " + ("on" if value else "off"), "info")

    def _apply_perf(self) -> None:
        try:
            self.session.sample_pps = max(1, int(self.sample_var.get()))
        except ValueError:
            pass
        try:
            self.session.max_packets = max(100, int(self.maxpkts_var.get()))
        except ValueError:
            pass
        try:
            self.app.autopilot.discover_every = max(10.0, float(self.discover_var.get()))
        except ValueError:
            pass
        self.sample_var.set(str(self.session.sample_pps))
        self.maxpkts_var.set(str(self.session.max_packets))
        self.discover_var.set(str(int(self.app.autopilot.discover_every)))
        self.toast("performance settings applied", "good")

    # -- exports ------------------------------------------------------------ #
    def _ask(self, title: str, default: str, kind: str = "") -> str:
        types = [("All files", "*.*")]
        if kind == "pcap":
            types = [("pcap", "*.pcap"), ("All files", "*.*")]
        elif kind == "html":
            types = [("HTML", "*.html"), ("All files", "*.*")]
        elif kind == "csv":
            types = [("CSV", "*.csv"), ("All files", "*.*")]
        elif kind == "json":
            types = [("JSON", "*.json"), ("All files", "*.*")]
        elif kind == "txt":
            types = [("Text", "*.txt"), ("All files", "*.*")]
        return filedialog.asksaveasfilename(parent=self.winfo_toplevel(),
                                            title=title, initialfile=default,
                                            defaultextension=os.path.splitext(default)[1],
                                            filetypes=types)

    def _export_pcap(self) -> None:
        path = self._ask("Save capture", "kaizercap-capture.pcap", "pcap")
        if not path:
            return
        ok, message = self.session.export_pcap(path)
        self.toast(f"saved {os.path.basename(path)}" if ok else message,
                   "good" if ok else "error")

    def _export_report(self) -> None:
        path = self._ask("Save report", "kaizercap-report.html", "html")
        if not path:
            return
        ok, message = self.session.export_report(path)
        self.toast(f"saved {os.path.basename(path)}" if ok else message,
                   "good" if ok else "error")

    def _export_web(self) -> None:
        path = self._ask("Save web activity", "kaizercap-web.csv", "csv")
        if not path:
            return
        result = self.app.console.execute(f'web export "{path}"')
        self.toast(result.text, "good" if result.ok else "error")

    def _export_creds(self) -> None:
        path = self._ask("Save credentials", "kaizercap-credentials.txt", "txt")
        if not path:
            return
        result = self.app.console.execute(f'creds export "{path}"')
        self.toast(result.text, "good" if result.ok else "error")

    def _export_session(self) -> None:
        path = self._ask("Save session", "kaizercap-session.json", "json")
        if not path:
            return
        result = self.app.console.execute(f'save "{path}"')
        self.toast(result.text, "good" if result.ok else "error")

    # -- diagnostics -------------------------------------------------------- #
    def _snapshot(self) -> None:
        payload = {"session": self.session.snapshot(),
                   "autopilot": self.app.autopilot.status(),
                   "capture": self.session.capture.snapshot() if self.session.capture else {},
                   "forward": self.session.forwarder.describe() if self.session.forwarder else {},
                   "poison": self.session.poisoner.describe() if self.session.poisoner else {}}
        w.JsonModal(self, "Session snapshot", payload)

    def _copy_diag(self) -> None:
        lines = [f"{APP_NAME} {__version__}",
                 f"python {platform.python_version()}",
                 f"scapy {util.scapy_available()}",
                 f"npcap {util.npcap_available()}",
                 f"admin {util.is_admin()}",
                 f"iface {self.session.info.summary() if self.session.info else '-'}",
                 f"queue {self.session.bus.qsize()} dropped {self.session.bus.dropped}"]
        try:
            self.clipboard_clear()
            self.clipboard_append("\n".join(lines))
            self.toast("diagnostics copied", "good")
        except Exception:
            pass

    def _set_npcap_status(self, text: str) -> None:
        try:
            self.npcap_status.configure(text=util.truncate(" ".join(text.split()), 96))
        except Exception:
            pass

    def _install_npcap(self) -> None:
        from ... import provision
        if getattr(self, "_npcap_busy", False):
            self.toast("Npcap installation is already running", "info")
            return
        if provision.npcap_installed():
            self.toast("Npcap is already installed", "info")
            return
        if not messagebox.askyesno(
                "Install Npcap",
                "Download and install Npcap (the packet capture driver) from npcap.com?\n\n"
                "Windows will ask for Administrator rights. Capture and interception "
                "stay limited until it is installed.",
                parent=self.winfo_toplevel()):
            return
        self._npcap_busy = True
        self._set_npcap_status("starting Npcap download ...")
        self.toast("installing Npcap in the background ...", "info")

        def log(message: str) -> None:
            try:
                self.after(0, lambda m=message: self._set_npcap_status(m))
            except Exception:
                pass

        def progress(name: str, done: int, total: int) -> None:
            if total:
                text = (f"Npcap: {done * 100 // max(total, 1)}% "
                        f"({util.human_bytes(done)} / {util.human_bytes(total)})")
            else:
                text = f"Npcap: {util.human_bytes(done)}"
            try:
                self.after(0, lambda t=text: self._set_npcap_status(t))
            except Exception:
                pass

        def work() -> None:
            ok = False
            try:
                ok = provision.install_npcap(log=log, progress=progress)
            except Exception as exc:  # pragma: no cover - defensive
                log(f"Npcap install failed: {exc}")
            try:
                self.after(0, lambda: self._npcap_done(ok))
            except Exception:
                pass

        threading.Thread(target=work, name="kc-npcap", daemon=True).start()

    def _npcap_done(self, ok: bool) -> None:
        self._npcap_busy = False
        self._refresh_diag()
        if ok:
            self.toast("Npcap installed", "good")
        else:
            self.toast("Npcap was not installed - see Advanced -> Diagnostics", "warn")

    def _stop_all(self) -> None:
        # Stop the autopilot thread first: it re-arms poisoning every cycle, so
        # a plain ``enabled = False`` would let it respawn the MITM we are about
        # to tear down. ``stop(restore=True)`` also restores the ARP caches.
        try:
            self.app.autopilot.stop(restore=True)
        except Exception:
            try:
                self.app.autopilot.enabled = False
            except Exception:
                pass
        try:
            self.app.autopilot.intercept = False
        except Exception:
            pass
        self.app.stop_mitm()
        self.session.stop_https_mitm()
        self.session.stop_ndp()
        self.session.stop_wifi_deauth()
        self.session.stop_wifi_monitor()
        self.session.stop_capture()
        self._sync_controls()
        self.toast("interception stopped and ARP caches restored", "good")
