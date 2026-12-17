"""Events: the live, clickable activity stream."""

from __future__ import annotations

import os
import tkinter as tk
from tkinter import filedialog
from typing import Any

from .. import theme
from .. import widgets as w
from .base import View, dim


KIND_FILTERS: list[tuple[str, str, set[str] | None]] = [
    ("all", "All", None),
    ("log", "Log", {"log", "alert", "state"}),
    ("lan", "LAN", {"host"}),
    ("web", "Web", {"web"}),
    ("creds", "Creds", {"cred"}),
    ("dns", "DNS", {"dns"}),
    ("scan", "Scan", {"scan"}),
    ("auto", "Auto", {"auto"}),
    ("console", "Console", {"console"}),
]


class EventsView(View):
    key = "events"
    nav_label = "Events"
    nav_icon = "terminal"
    title = "Events"
    subtitle = ("Everything the engine reports, newest at the bottom. Click a tag "
                "to mute that kind, or click a line to inspect its payload.")

    def build(self) -> None:
        bar = self.toolbar()
        self.search = w.SearchEntry(bar, "filter events ...", width=30,
                                    on_change=self._on_search)
        self.search.pack(side="left")
        self.segmented = w.Segmented(bar, [(k, t) for k, t, _ in KIND_FILTERS],
                                     self._on_kind)
        self.segmented.pack(side="left", padx=(10, 0))

        self.count_label = dim(bar, "0 events")
        self.count_label.pack(side="right", padx=(8, 0))

        self._hold = False
        self.hold_btn = self.add_action("Pause", self._toggle_hold, icon="pause")
        self.add_action("Export", self._export, icon="download")
        self.add_action("Clear", self._clear, icon="trash")

        self.mute_bar = tk.Frame(self.body, bg=theme.BG)
        self.mute_bar.pack(side="top", fill="x", pady=(0, 6))

        self.stream = w.EventStream(self.body, on_mute_change=self._mutes_changed)
        self.stream.pack(side="top", fill="both", expand=True)
        self._render_mutes()

    # -- actions ----------------------------------------------------------- #
    def _on_search(self, text: str) -> None:
        self.stream.set_search(text)

    def _on_kind(self, key: str) -> None:
        for k, _label, kinds in KIND_FILTERS:
            if k == key:
                self.stream.set_kinds(kinds)
                return

    def _toggle_hold(self) -> None:
        self._hold = not self._hold
        self.stream.set_autoscroll(not self._hold)
        self.hold_btn.set_text("Resume" if self._hold else "Pause")
        self.hold_btn.set_icon("play" if self._hold else "pause")
        self.toast("stream paused" if self._hold else "stream resumed", "info")

    def _clear(self) -> None:
        self.stream.clear()
        self.count_label.configure(text="0 events")
        self.app.reset_event_badge()

    def clear(self) -> None:
        self._clear()

    def _export(self) -> None:
        path = filedialog.asksaveasfilename(
            parent=self.winfo_toplevel(), title="Export events",
            defaultextension=".log",
            initialfile="kaizercap-events.log",
            filetypes=[("Log file", "*.log"), ("Text file", "*.txt")],
        )
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(self.stream.export_text())
            self.toast(f"exported {os.path.basename(path)}", "good")
        except Exception as exc:
            self.toast(f"export failed: {exc}", "error")

    # -- streaming --------------------------------------------------------- #
    def feed(self, kind: str, data: Any, ts: float | None = None) -> None:
        self.stream.append(kind, data, ts=ts)

    def search_text(self, text: str) -> None:
        self.search.set(text or "")
        self.stream.set_search(text or "")

    # -- mute chips -------------------------------------------------------- #
    def _mutes_changed(self, muted: set[str]) -> None:
        self._render_mutes()

    def _render_mutes(self) -> None:
        for child in self.mute_bar.winfo_children():
            child.destroy()
        muted = sorted(self.stream.muted)
        if not muted:
            dim(self.mute_bar, "every event kind is shown").pack(side="left")
            return
        dim(self.mute_bar, "muted:").pack(side="left", padx=(0, 8))
        for kind in muted:
            pill = w.Pill(self.mute_bar, kind, theme.tag_color(kind),
                          bg=theme.mix(theme.PANEL, theme.BLACK, 0.25),
                          command=lambda k=kind: self.stream.unmute(k))
            pill.pack(side="left", padx=(0, 6))
        w.Button(self.mute_bar, "unmute all", self.stream.unmute_all,
                 kind="flat", bg=theme.BG, padx=6, pady=1,
                 font=theme.FONT_UI_XS).pack(side="left", padx=(4, 0))

    def poll(self) -> None:
        total = self.stream.count()
        visible = self.stream.visible_count()
        if visible == total:
            text = f"{total} events"
        else:
            text = f"{visible} of {total} events"
        self.count_label.configure(text=text)
