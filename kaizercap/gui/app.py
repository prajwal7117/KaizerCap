"""KaizerCap main window.

The application is a thin shell around :class:`Session`: a navigation bar, an
autopilot strip, a collapsible omnibar, the eight work surfaces and a status
bar. Background threads only push events; every widget is touched from the Tk
pump on the main thread.
"""

from __future__ import annotations

import os
import sys
import time
import tkinter as tk
from tkinter import ttk
from typing import Any

from .. import APP_NAME, APP_TAGLINE, AUTHOR, __version__, util
from ..core import netinfo
from ..core.autopilot import AutoPilot
from ..core.console import Console
from ..core.events import Event, K
from ..core.session import Session
from . import branding, theme
from . import widgets as w
from .views import VIEWS
from .views.base import fmt_count, fmt_ago

PUMP_MS = 120
CHROME_MS = 500
VIEW_POLL_MS = 1000


class KaizerCapApp(tk.Tk):
    def __init__(self, iface: str | None = None):
        util.enable_dpi_awareness()
        super().__init__()
        self.withdraw()
        self.title(f"{APP_NAME}  ·  {APP_TAGLINE}")
        self.configure(bg=theme.BG)
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        width = min(1720, max(1180, sw - 80))
        height = min(1040, max(720, sh - 120))
        self.geometry(f"{width}x{height}+{max(0, (sw - width) // 2)}+"
                      f"{max(0, (sh - height) // 2 - 20)}")
        self.minsize(1180, 720)
        theme.apply(self)
        branding.apply_branding(self)

        self.session = Session()
        self.autopilot = AutoPilot(self.session, self.session.bus, intercept=True)
        self.console = Console(self.session, self.autopilot)
        self.brand = branding.Brand(self)

        self._iface_hint = iface
        self.views: dict[str, Any] = {}
        self._current = ""
        self._unseen = 0
        self._auto_sig = None
        self._last_auto = 0.0
        self._closing = False
        self._pump_job: str | None = None
        self._chrome_job: str | None = None
        self._poll_job: str | None = None
        self._last_chrome = 0.0
        self._hist_idx = 0
        self._packets_seen = 0

        self._build_nav()
        self._build_auto_strip()
        self._build_status()
        self._build_content()
        self._build_omnibar()
        self.toasts = w.ToastStack(self)
        self.toasts.lift()

        self.protocol("WM_DELETE_WINDOW", self.shutdown)
        self.bind("<Control-f>", lambda e: self._focus_search())
        self.bind("<Control-l>", lambda e: self._toggle_omnibar())
        self.bind("<F5>", lambda e: self._redetect())

        self.show_view("events")
        self.after(80, self._reveal)
        self.after(350, self._boot)
        self._schedule()

    # ------------------------------------------------------------------ #
    # chrome
    # ------------------------------------------------------------------ #
    def _reveal(self) -> None:
        self.deiconify()
        try:
            self.lift()
        except Exception:
            pass

    def _build_nav(self) -> None:
        nav = tk.Frame(self, bg=theme.NAV)
        nav.pack(side="top", fill="x")

        lockup = self.brand.build(nav)
        lockup.pack(side="left", padx=(12, 12), pady=6)

        # allocate the right-hand cluster before the nav items so a narrower
        # window truncates the wide nav strip rather than the controls
        right = tk.Frame(nav, bg=theme.NAV)
        right.pack(side="right", padx=(0, 12))

        items = tk.Frame(nav, bg=theme.NAV)
        items.pack(side="left", fill="y")
        self._nav_buttons: dict[str, w.NavButton] = {}
        for cls in VIEWS:
            button = w.NavButton(items, cls.key, cls.nav_label, cls.nav_icon,
                                 self.show_view, bg=theme.NAV)
            button.pack(side="left", fill="y")
            self._nav_buttons[cls.key] = button
        self._nav_brand = lockup
        self._nav_right = right
        self._nav_items = items
        self._nav_full_need = 0.0

        w.IconButton(right, "info", self._about, size=17, bg=theme.NAV,
                     color=theme.TEXT_DIM, tooltip="About").pack(side="right", padx=2)
        w.IconButton(right, "terminal", self._toggle_omnibar, size=17,
                     bg=theme.NAV, color=theme.GREEN,
                     tooltip="Omnibar (Ctrl+L)").pack(side="right", padx=2)
        self.admin_pill = w.Pill(right, "standard", theme.ORANGE, bg=theme.NAV,
                                 command=self.elevate)
        self.admin_pill.pack(side="right", padx=(0, 12))

        auto_box = tk.Frame(right, bg=theme.NAV)
        auto_box.pack(side="right", padx=(0, 14))
        tk.Label(auto_box, text="AUTO", bg=theme.NAV, fg=theme.GREEN,
                 font=theme.FONT_BADGE).pack(side="left", padx=(0, 5))
        self.auto_var = tk.BooleanVar(value=False)
        self.auto_switch = w.Switch(auto_box, self.auto_var, self._on_auto,
                                    bg=theme.NAV, width=38, height=20)
        self.auto_switch.pack(side="left")

        self.iface_var = tk.StringVar()
        self.iface_combo = ttk.Combobox(right, textvariable=self.iface_var,
                                        state="readonly", width=16)
        self.iface_combo.pack(side="right", padx=(0, 10))
        self.iface_combo.bind("<<ComboboxSelected>>", self._on_iface_selected)
        nav.bind("<Configure>", self._on_nav_configure)

    def _on_nav_configure(self, event: Any) -> None:
        if not self._nav_full_need:
            self.update_idletasks()
            self._nav_full_need = (
                self._nav_brand.winfo_reqwidth()
                + self._nav_items.winfo_reqwidth()
                + self._nav_right.winfo_reqwidth() + 36)
        compact = event.width < self._nav_full_need
        if compact == getattr(self, "_nav_compact", None):
            return
        self._nav_compact = compact
        for button in self._nav_buttons.values():
            button.set_compact(compact)

    def _build_auto_strip(self) -> None:
        strip = tk.Frame(self, bg=theme.PANEL_ALT)
        strip.pack(side="top", fill="x")
        inner = tk.Frame(strip, bg=theme.PANEL_ALT)
        inner.pack(fill="both", expand=True, padx=14, pady=6)

        self._dot = tk.Canvas(inner, width=12, height=12, bg=theme.PANEL_ALT,
                              highlightthickness=0, bd=0)
        self._dot.pack(side="left")
        self._dot_item = self._dot.create_oval(2, 2, 10, 10, fill=theme.MUTED,
                                               outline="")
        self.phase_label = tk.Label(inner, text="OFF", bg=theme.PANEL_ALT,
                                    fg=theme.MUTED,
                                    font=("Segoe UI Semibold", 8))
        self.phase_label.pack(side="left", padx=(7, 10))

        # right-hand controls are packed first so they survive a narrow window
        self.strip_counts = tk.Label(inner, text="", bg=theme.PANEL_ALT,
                                     fg=theme.TEXT_DIM, font=theme.FONT_UI_XS)
        self.strip_counts.pack(side="right", padx=(10, 0))

        self.elevate_btn = w.Button(inner, "Elevate", self.elevate, kind="warn",
                                    bg=theme.PANEL_ALT, padx=8, pady=3,
                                    font=theme.FONT_UI_XS)
        self.elevate_btn.pack(side="right", padx=(6, 0))
        self.intercept_btn = w.Button(inner, "Intercept", self._toggle_intercept,
                                      kind="default", bg=theme.PANEL_ALT,
                                      padx=8, pady=3, font=theme.FONT_UI_XS)
        self.intercept_btn.pack(side="right", padx=(6, 0))
        self.discover_btn = w.Button(inner, "Discover", self._discover,
                                     kind="accent", bg=theme.PANEL_ALT,
                                     padx=8, pady=3, font=theme.FONT_UI_XS)
        self.discover_btn.pack(side="right", padx=(6, 0))

        self.auto_msg = tk.Label(inner, text="autopilot is off",
                                 bg=theme.PANEL_ALT, fg=theme.TEXT_DIM,
                                 font=theme.FONT_UI_SM, anchor="w")
        self.auto_msg.pack(side="left", fill="x", expand=True)

    def _build_status(self) -> None:
        bar = tk.Frame(self, bg=theme.NAV)
        bar.pack(side="bottom", fill="x")
        self.status_iface = tk.Label(bar, text="detecting interface ...", bg=theme.NAV,
                                     fg=theme.TEXT_DIM, font=theme.FONT_UI_XS,
                                     anchor="w")
        self.status_iface.pack(side="left", padx=12)
        self.status_version = tk.Label(bar, text=f"{APP_NAME} {__version__}  ·  by {AUTHOR}",
                                       bg=theme.NAV, fg=theme.MUTED,
                                       font=theme.FONT_UI_XS)
        self.status_version.pack(side="right", padx=12)
        self.status_uptime = tk.Label(bar, text="0s", bg=theme.NAV,
                                      fg=theme.TEXT_DIM, font=theme.FONT_UI_XS)
        self.status_uptime.pack(side="right", padx=12)
        self.status_capture = tk.Label(bar, text="capture off", bg=theme.NAV,
                                       fg=theme.TEXT_DIM, font=theme.FONT_UI_XS)
        self.status_capture.pack(side="right", padx=12)

    def _build_content(self) -> None:
        self.content = tk.Frame(self, bg=theme.BG)
        self.content.pack(side="top", fill="both", expand=True)
        for cls in VIEWS:
            view = cls(self.content, self)
            view.pack(fill="both", expand=True)
            view.pack_forget()
            self.views[cls.key] = view

    def _build_omnibar(self) -> None:
        self.omni = tk.Frame(self, bg=theme.BG_DEEP, height=250)
        top = tk.Frame(self.omni, bg=theme.BG_DEEP)
        top.pack(fill="x", padx=12, pady=(8, 4))
        tk.Label(top, text="GLOBAL SEARCH", bg=theme.BG_DEEP, fg=theme.MUTED,
                 font=("Segoe UI Semibold", 7)).pack(side="left", padx=(0, 8))
        self.omni_search = w.SearchEntry(top, "filter the current view ...",
                                         width=42, bg=theme.BG_DEEP,
                                         on_submit=self._global_search)
        self.omni_search.pack(side="left")
        tk.Label(top, text="Enter to filter · commands below · Ctrl+L toggles",
                 bg=theme.BG_DEEP, fg=theme.MUTED,
                 font=theme.FONT_UI_XS).pack(side="left", padx=(12, 0))

        wrap = tk.Frame(self.omni, bg=theme.BG_DEEP)
        wrap.pack(fill="both", expand=True, padx=12)
        self.console_text = tk.Text(wrap, bg=theme.BG_DEEP, fg=theme.TEXT,
                                    insertbackground=theme.GREEN, relief="flat",
                                    bd=0, wrap="none", height=8,
                                    font=theme.mono_font(self, 9), padx=8, pady=6,
                                    state="disabled")
        vsb = ttk.Scrollbar(wrap, orient="vertical", command=self.console_text.yview)
        self.console_text.configure(yscrollcommand=vsb.set)
        self.console_text.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        wrap.rowconfigure(0, weight=1)
        wrap.columnconfigure(0, weight=1)
        self.console_text.tag_configure("cmd", foreground=theme.GREEN)
        self.console_text.tag_configure("ok", foreground=theme.TEXT_DIM)
        self.console_text.tag_configure("err", foreground=theme.RED)
        self.console_text.tag_configure("banner", foreground=theme.CYAN)

        prompt = tk.Frame(self.omni, bg=theme.BG_DEEP)
        prompt.pack(fill="x", padx=12, pady=(4, 10))
        tk.Label(prompt, text="$", bg=theme.BG_DEEP, fg=theme.GREEN,
                 font=theme.mono_font(self, 10)).pack(side="left", padx=(2, 6))
        self.console_entry = tk.Entry(prompt, bg=theme.BG_DEEP, fg=theme.TEXT,
                                      insertbackground=theme.GREEN, relief="flat",
                                      bd=0, font=theme.mono_font(self, 10))
        self.console_entry.pack(side="left", fill="x", expand=True, ipady=3)
        self.console_entry.bind("<Return>", self._run_command)
        self.console_entry.bind("<Up>", self._history_up)
        self.console_entry.bind("<Down>", self._history_down)
        self.console_entry.bind("<Escape>", lambda e: self._toggle_omnibar())

        self._console_write(f"{APP_NAME} {__version__} ready. "
                            "Type 'help' for the command list.", "banner")

    # ------------------------------------------------------------------ #
    # view switching
    # ------------------------------------------------------------------ #
    def show_view(self, key: str) -> None:
        view = self.views.get(key)
        if view is None or key == self._current:
            return
        current = self.views.get(self._current)
        if current is not None:
            current.on_hide()
            current.pack_forget()
        self._current = key
        view.pack(fill="both", expand=True)
        for nav_key, button in self._nav_buttons.items():
            button.set_selected(nav_key == key)
        if key == "events":
            self.reset_event_badge()
        try:
            view.on_show()
        except Exception as exc:
            self.toast(f"{key} view error: {exc}", "error")

    def view(self, key: str) -> Any:
        return self.views.get(key)

    def reset_event_badge(self) -> None:
        self._unseen = 0
        button = self._nav_buttons.get("events")
        if button:
            button.set_badge("")

    def _focus_search(self) -> None:
        view = self.views.get(self._current)
        widget = getattr(view, "search", None)
        if widget is not None and hasattr(widget, "entry"):
            widget.entry.focus_set()
        elif self.omni.winfo_ismapped():
            self.omni_search.entry.focus_set()

    def _global_search(self, text: str) -> None:
        view = self.views.get(self._current)
        if view is None:
            return
        if hasattr(view, "search_text"):
            view.search_text(text)
        elif hasattr(view, "search"):
            view.search(text)

    # ------------------------------------------------------------------ #
    # startup
    # ------------------------------------------------------------------ #
    def _boot(self) -> None:
        if self._closing:
            return
        if self._iface_hint:
            try:
                self.session.set_iface_pref(self._iface_hint)
                self.session.autodetect(self._iface_hint)
            except Exception:
                pass
        self.autopilot.start()
        self.auto_var.set(True)
        self._refresh_ifaces()
        self._refresh_chrome(force=True)
        self.toast("autopilot engaged - detecting, discovering, intercepting", "good")

    # ------------------------------------------------------------------ #
    # pump
    # ------------------------------------------------------------------ #
    def _schedule(self) -> None:
        if self._closing:
            return
        self._pump_job = self.after(PUMP_MS, self._pump)
        self._chrome_job = self.after(CHROME_MS, self._chrome_tick)
        self._poll_job = self.after(VIEW_POLL_MS, self._poll_tick)

    def _pump(self) -> None:
        if self._closing:
            return
        try:
            events = self.session.bus.drain(1800)
        except Exception:
            events = []
        for event in events:
            try:
                self._dispatch(event)
            except Exception as exc:
                self._console_write(f"dispatch error: {exc}", "err")
        self._pump_job = self.after(PUMP_MS, self._pump)

    def _dispatch(self, event: Event) -> None:
        kind = event.kind
        data = event.data
        events_view = self.views.get("events")

        if kind == K.PACKET:
            self._packets_seen += 1
            view = self.views.get("capture")
            if view is not None:
                view.feed(kind, data, event.ts)
            return

        here = events_view is not None and events_view.visible

        if kind == K.AUTO and isinstance(data, dict):
            self._apply_auto(data)
            signature = (data.get("phase"), data.get("message"))
            if signature != self._auto_sig:
                self._auto_sig = signature
                if events_view is not None:
                    events_view.feed(kind, data, event.ts)
                if not here:
                    self._unseen += 1
            return

        if events_view is not None:
            events_view.feed(kind, data, event.ts)
        if not here:
            self._unseen += 1

        if kind == K.HOST:
            self.views["lan"].feed(kind, data, event.ts)
        elif kind == K.WEB:
            self.views["web"].feed(kind, data, event.ts)
            try:
                self.views["dns"].feed(kind, data, event.ts)
            except Exception:
                pass
        elif kind == K.CRED:
            self.views["loot"].feed(kind, data, event.ts)
        elif kind == K.DNS:
            self.views["dns"].feed(kind, data, event.ts)
        elif kind == K.SCAN:
            self.views["recon"].feed(kind, data, event.ts)
        elif kind == K.RULE:
            try:
                self.views["dns"].refresh_rules()
            except Exception:
                pass
            if isinstance(data, dict) and ("redirect" in data or "dns" in data):
                try:
                    self.views["web"].refresh_redirect()
                except Exception:
                    pass
        elif kind == K.STATE:
            if isinstance(data, dict) and data.get("what") == "mitm":
                try:
                    self.views["lan"].poll()
                except Exception:
                    pass
            elif isinstance(data, dict) and data.get("what") == "network":
                try:
                    self.views["lan"].reload()
                except Exception:
                    pass
                self._refresh_ifaces()
                self._refresh_chrome(force=True)
                self.toast(f"network changed - now on {data.get('iface', '?')} "
                           f"{data.get('ip', '')}", "warn")
        elif kind == K.ALERT and isinstance(data, dict):
            level = str(data.get("level", "warn"))
            self.toast(f"{data.get('title', 'alert')}: {data.get('msg', '')}",
                       "error" if level in ("error", "danger") else "warn")

    def _apply_auto(self, data: dict[str, Any]) -> None:
        self._last_auto = time.time()
        phase = str(data.get("phase", "off"))
        color = theme.phase_color(phase)
        try:
            self._dot.itemconfigure(self._dot_item, fill=color)
        except Exception:
            pass
        self.phase_label.configure(text=phase.upper(), fg=color)
        self.auto_msg.configure(text=str(data.get("message", "")))

        pps = data.get("pps", 0) or 0
        self.strip_counts.configure(
            text=f"{data.get('hosts', 0)} hosts · {data.get('sites', 0)} sites · "
                 f"{data.get('creds', 0)} creds · {data.get('dns', 0)} dns · "
                 f"{int(float(pps))} pps")
        intercept = bool(data.get("intercept"))
        self.intercept_btn.set_text("Intercept ON" if intercept else "Intercept off")
        self.intercept_btn.set_kind("accent" if intercept else "default")

        if data.get("admin"):
            self.elevate_btn.set_text("Administrator")
            self.elevate_btn.set_kind("ghost")
            self.admin_pill.set("admin", theme.GREEN, theme.NAV)
        else:
            self.elevate_btn.set_text("Elevate")
            self.elevate_btn.set_kind("warn")
            self.admin_pill.set("standard", theme.ORANGE, theme.NAV)
        self.auto_var.set(bool(data.get("enabled")))

    def _chrome_tick(self) -> None:
        if self._closing:
            return
        self._refresh_chrome()
        self._chrome_job = self.after(CHROME_MS, self._chrome_tick)

    def _refresh_chrome(self, force: bool = False) -> None:
        now = time.time()
        if not force and now - self._last_chrome < 0.45:
            return
        self._last_chrome = now
        try:
            snap = self.session.snapshot()
        except Exception:
            return

        if now - self._last_auto > 2.0:
            try:
                self._apply_auto(self.autopilot.status())
            except Exception:
                pass
        else:
            self.auto_var.set(self.autopilot.enabled)

        hosts = snap.get("hosts", 0)
        sites = snap.get("sites", 0)
        creds = snap.get("creds", 0)
        dns_hits = snap.get("dns_hits", 0)
        cap = snap.get("capture") or {}
        info = snap.get("iface") or {}

        self._badge("events", fmt_count(self._unseen) if self._unseen else "")
        self._badge("lan", fmt_count(hosts) if hosts else "")
        self._badge("web", fmt_count(sites) if sites else "")
        self._badge("capture", fmt_count(cap.get("packets", 0))
                    if cap.get("packets") else "")
        self._badge("loot", fmt_count(creds) if creds else "", theme.ORANGE)
        self._badge("dns", fmt_count(dns_hits) if dns_hits else "", theme.PURPLE)
        open_ports = sum(1 for rows in self.session.scan_results.values()
                         for row in rows if str(row.get("state", "")).lower() == "open")
        self._badge("recon", fmt_count(open_ports) if open_ports else "", theme.CYAN)

        capturing = bool(cap.get("running"))
        self._nav_buttons["lan"].set_muted(not info)
        self._nav_buttons["web"].set_muted(not capturing)
        self._nav_buttons["capture"].set_muted(not capturing)
        self._nav_buttons["dns"].set_muted(self.session.forwarder is None)

        if info:
            gateway = info.get("gateway") or "-"
            self.status_iface.configure(
                text=f"{info.get('name', '?')}  {info.get('ip', '?')}  "
                     f"{info.get('cidr') or ''}  gw {gateway}")
            if info.get("name"):
                self.iface_var.set(info["name"])
        else:
            self.status_iface.configure(text="no interface detected")
        self.status_capture.configure(
            text=f"capture {'on' if capturing else 'off'} · "
                 f"{cap.get('packets', 0):,} pkts · {cap.get('pps', 0)} pps · "
                 f"{util.human_bytes(cap.get('bytes', 0))}")
        self.status_uptime.configure(text=util.fmt_duration(snap.get("uptime", 0)))

        if self.session.info and self.session.poisoner:
            poi = self.session.poisoner
            self.intercept_btn.set_text("Intercept ON" if poi.running else "Intercept off")
            self.intercept_btn.set_kind("accent" if poi.running else "default")

    def _badge(self, key: str, text: str, color: str = theme.RED) -> None:
        button = self._nav_buttons.get(key)
        if button is not None:
            button.set_badge(text, color)

    def _poll_tick(self) -> None:
        if self._closing:
            return
        for key, view in self.views.items():
            try:
                view.poll()
            except Exception as exc:
                self._console_write(f"{key} poll error: {exc}", "err")
        self._poll_job = self.after(VIEW_POLL_MS, self._poll_tick)

    # ------------------------------------------------------------------ #
    # autopilot / mitm
    # ------------------------------------------------------------------ #
    def _on_auto(self, value: bool) -> None:
        if value:
            self.autopilot.start()
            self.toast("autopilot engaged", "good")
        else:
            self.autopilot.stop(restore=True)
            self.toast("autopilot disengaged, ARP caches restored", "info")
        self._refresh_chrome(force=True)

    def _toggle_intercept(self) -> None:
        self.set_intercept(not self.autopilot.intercept)

    def set_intercept(self, value: bool) -> None:
        self.autopilot.set_intercept(bool(value))
        self.auto_var.set(self.autopilot.enabled or bool(value))
        if not value:
            self.session.stop_mitm(restore=True)
            self.toast("interception off, ARP caches restored", "info")
            self._refresh_chrome(force=True)
            return
        if not util.is_admin():
            self.toast("Administrator required for ARP interception - use Elevate",
                       "error")
            self._refresh_chrome(force=True)
            return
        ok, reason = self.session.start_mitm(None, fullduplex=True)
        self.toast(reason, "good" if ok else "warn")
        self._refresh_chrome(force=True)

    def start_mitm(self, targets: list[str] | None = None,
                   interval: float = 1.1) -> None:
        if not util.is_admin():
            self.toast("Administrator required - click Elevate to relaunch", "error")
            return
        if not self.session.info:
            self.session.autodetect()
        if not self.session.info:
            self.toast("no interface detected yet", "error")
            return
        self.autopilot.intercept = True
        ok, reason = self.session.start_mitm(targets or None, fullduplex=True,
                                             interval=max(0.3, interval))
        self.toast(reason, "good" if ok else "error")
        if ok:
            self.auto_var.set(True)
            if self.session.redirect_url:
                try:
                    self.session.start_https_mitm(self.session.redirect_url)
                except Exception:
                    pass
            try:
                self.views["lan"].reload()
            except Exception:
                pass
        self._refresh_chrome(force=True)

    def stop_mitm(self) -> None:
        self.autopilot.intercept = False
        try:
            self.session.stop_https_mitm()
        except Exception:
            pass
        self.session.stop_mitm(restore=True)
        self.toast("interception stopped, ARP caches restored", "good")
        try:
            self.views["lan"].reload()
        except Exception:
            pass
        self._refresh_chrome(force=True)

    def _discover(self) -> None:
        if not self.session.info:
            self.session.autodetect()
        self.session.scan_hosts(resolve=True)
        self.toast("ARP sweep started", "info")

    # ------------------------------------------------------------------ #
    # interface
    # ------------------------------------------------------------------ #
    def _refresh_ifaces(self) -> None:
        try:
            names = [i.name for i in netinfo.list_ifaces(include_down=False)]
        except Exception:
            names = []
        self.iface_combo.configure(values=names)
        if self.session.info and self.session.info.name in names:
            self.iface_var.set(self.session.info.name)
        elif names and not self.iface_var.get():
            self.iface_var.set(names[0])

    def _on_iface_selected(self, _event: Any = None) -> None:
        name = self.iface_var.get()
        if not name:
            return
        target = None
        try:
            for iface in netinfo.list_ifaces(include_down=False):
                if iface.name == name:
                    target = iface
                    break
        except Exception:
            target = None
        if target is None:
            self.toast("interface not found", "error")
            return
        was_running = bool(self.session.capture and self.session.capture.running)
        self.session.set_iface_pref(target.key)
        info = self.session.autodetect(target.key)
        if info and was_running:
            self.session.start_capture()
        self._refresh_ifaces()
        self._refresh_chrome(force=True)
        self.toast(f"using {info.name}" if info else "interface switch failed",
                   "good" if info else "error")

    def _redetect(self) -> None:
        was_running = bool(self.session.capture and self.session.capture.running)
        self.session.set_iface_pref(None)
        info = self.session.autodetect(None)
        if info and was_running:
            self.session.start_capture()
        self._refresh_ifaces()
        self._refresh_chrome(force=True)
        self.toast(f"detected {info.name}" if info else "no interface found",
                   "good" if info else "error")

    # ------------------------------------------------------------------ #
    # omnibar
    # ------------------------------------------------------------------ #
    def _toggle_omnibar(self) -> None:
        try:
            if self.omni.winfo_ismapped():
                self.omni.pack_forget()
            else:
                self.omni.pack(side="top", fill="x", before=self.content)
                self.console_entry.focus_set()
        except Exception:
            pass

    def _console_write(self, text: str, tag: str = "ok") -> None:
        try:
            self.console_text.configure(state="normal")
            self.console_text.insert("end", text + "\n", tag)
            self.console_text.see("end")
            self.console_text.configure(state="disabled")
        except Exception:
            pass

    def _run_command(self, _event: Any = None) -> str:
        line = self.console_entry.get().strip()
        if not line:
            return "break"
        self.console_entry.delete(0, "end")
        self._console_write("$ " + line, "cmd")
        try:
            result = self.console.execute(line)
        except Exception as exc:
            self._console_write(f"error: {exc}", "err")
            return "break"
        for output in result.lines:
            self._console_write(output, "ok" if result.ok else "err")
        if result.action == "clear":
            self.views["events"].clear()
        elif result.action in ("mute", "unmute"):
            self.views["events"].stream.set_muted(self.console.ignored)
        else:
            summary = (result.lines[-1] if result.lines else "ok")
            self.views["events"].feed("console", {"msg": line + "  ->  " + summary})
        self._hist_idx = len(self.console.history)
        self.auto_var.set(self.autopilot.enabled)
        self._refresh_chrome(force=True)
        return "break"

    def _history_up(self, _event: Any = None) -> str:
        history = self.console.history
        if not history:
            return "break"
        self._hist_idx = max(0, self._hist_idx - 1)
        self.console_entry.delete(0, "end")
        self.console_entry.insert(0, history[self._hist_idx])
        return "break"

    def _history_down(self, _event: Any = None) -> str:
        history = self.console.history
        self._hist_idx = min(len(history), self._hist_idx + 1)
        self.console_entry.delete(0, "end")
        if self._hist_idx < len(history):
            self.console_entry.insert(0, history[self._hist_idx])
        return "break"

    # ------------------------------------------------------------------ #
    # about / elevation / shutdown
    # ------------------------------------------------------------------ #
    def _about(self) -> None:
        branding.show_about(self, self.brand)

    def elevate(self) -> None:
        if util.is_admin():
            self.toast("already running as Administrator", "info")
            return
        if os.name != "nt":
            self.toast("elevation is handled by the launcher on this platform", "warn")
            return
        try:
            import ctypes
            root = os.path.dirname(os.path.dirname(os.path.dirname(
                os.path.abspath(__file__))))
            rc = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, "-m kaizercap", root, 1)
        except Exception as exc:
            self.toast(f"elevation failed: {exc}", "error")
            return
        if int(rc) > 32:
            self.toast("elevated instance starting - closing this one", "good")
            self.after(400, self.shutdown)
        else:
            self.toast("elevation was cancelled", "warn")

    def toast(self, message: str, level: str = "info") -> None:
        try:
            self.toasts.show(message, level)
        except Exception:
            pass

    def shutdown(self) -> None:
        if self._closing:
            return
        self._closing = True
        for job in (self._pump_job, self._chrome_job, self._poll_job):
            if job:
                try:
                    self.after_cancel(job)
                except Exception:
                    pass
        try:
            self.autopilot.stop(restore=True)
        except Exception:
            pass
        try:
            self.session.shutdown()
        except Exception:
            pass
        try:
            self.destroy()
        except Exception:
            pass


def main(iface: str | None = None) -> int:
    app = KaizerCapApp(iface)
    try:
        app.mainloop()
    except KeyboardInterrupt:
        app.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
