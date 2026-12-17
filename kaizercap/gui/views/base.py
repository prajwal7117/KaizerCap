"""Shared scaffolding for the work surfaces.

Each view owns its widgets and is fed by the application pump on the Tk main
thread. Views never read the event queue and never touch a worker thread; when
they need fresh state they ask the session for a snapshot.
"""

from __future__ import annotations

import time
import tkinter as tk
from tkinter import ttk
from typing import Any, Callable, Iterable, Sequence

from ... import util
from .. import theme
from .. import widgets as w


# --------------------------------------------------------------------------- #
# formatting
# --------------------------------------------------------------------------- #
def fmt_ago(seconds: float) -> str:
    seconds = max(0.0, float(seconds or 0.0))
    if seconds < 60:
        return f"{int(seconds)}s"
    if seconds < 3600:
        return f"{int(seconds / 60)}m"
    if seconds < 86400:
        return f"{int(seconds / 3600)}h"
    return f"{int(seconds / 86400)}d"


def fmt_count(n: Any) -> str:
    try:
        n = int(n or 0)
    except (TypeError, ValueError):
        return "0"
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 10_000:
        return f"{n / 1000:.1f}k"
    return str(n)


def short(text: Any, limit: int = 90) -> str:
    s = str(text if text is not None else "").replace("\n", " ").replace("\r", " ")
    return s if len(s) <= limit else s[: limit - 1] + "…"


def label(parent: tk.Misc, text: str, *, fg: str = theme.TEXT,
          font: tuple = theme.FONT_UI_SM, bg: str | None = None,
          **kw: Any) -> tk.Label:
    return tk.Label(parent, text=text, fg=fg, font=font,
                    bg=bg or _parent_bg(parent), **kw)


def dim(parent: tk.Misc, text: str, **kw: Any) -> tk.Label:
    kw.setdefault("font", theme.FONT_UI_XS)
    return label(parent, text, fg=theme.MUTED, **kw)


def _parent_bg(parent: tk.Misc) -> str:
    try:
        return str(parent.cget("bg")) or theme.BG
    except Exception:
        return theme.BG


def field(parent: tk.Misc, caption: str, variable: tk.Variable, *,
          width: int | None = None, hint: str = "",
          bg: str = theme.PANEL, show: str | None = None) -> tk.Entry:
    tk.Label(parent, text=caption, bg=bg, fg=theme.TEXT_DIM,
             font=theme.FONT_UI_XS, anchor="w").pack(fill="x", pady=(7, 2))
    entry = tk.Entry(parent, textvariable=variable, bg=theme.INPUT, fg=theme.TEXT,
                     insertbackground=theme.GREEN, relief="flat", bd=0,
                     highlightthickness=1, highlightbackground=theme.BORDER_SOFT,
                     highlightcolor=theme.GREEN, font=theme.FONT_UI_SM)
    if width:
        entry.configure(width=width)
    if show:
        entry.configure(show=show)
    entry.pack(fill="x", ipady=4)
    if hint:
        tk.Label(parent, text=hint, bg=bg, fg=theme.MUTED, font=theme.FONT_UI_XS,
                 anchor="w", justify="left", wraplength=320).pack(fill="x", pady=(2, 0))
    return entry


def apply_filter(table: w.DataTable,
                 predicate: Callable[[str, tuple], bool]) -> None:
    """Detach rows that no longer match, reattach rows that do."""
    attached = set(table.tree.get_children())
    for iid in table.ids():
        if predicate(iid, table.values(iid)):
            if iid not in attached:
                table.tree.reattach(iid, "", "end")
        elif iid in attached:
            table.tree.detach(iid)


# --------------------------------------------------------------------------- #
# base view
# --------------------------------------------------------------------------- #
class View(tk.Frame):
    key = ""
    nav_label = ""
    nav_icon = "terminal"
    title = ""
    subtitle = ""

    def __init__(self, parent: tk.Misc, app: Any):
        super().__init__(parent, bg=theme.BG)
        self.app = app
        self.session = app.session
        self._visible = False

        head = tk.Frame(self, bg=theme.BG)
        head.pack(fill="x", padx=18, pady=(14, 10))
        left = tk.Frame(head, bg=theme.BG)
        left.pack(side="left", fill="x", expand=True)
        tk.Label(left, text=self.title, bg=theme.BG, fg=theme.TEXT,
                 font=theme.FONT_TITLE, anchor="w").pack(anchor="w")
        tk.Label(left, text=self.subtitle, bg=theme.BG, fg=theme.MUTED,
                 font=theme.FONT_UI_XS, anchor="w", justify="left",
                 wraplength=760).pack(anchor="w", pady=(1, 0))
        self.header_actions = tk.Frame(head, bg=theme.BG)
        self.header_actions.pack(side="right", anchor="ne")

        self.body = tk.Frame(self, bg=theme.BG)
        self.body.pack(fill="both", expand=True, padx=18, pady=(0, 12))
        self.build()

    # -- construction helpers --------------------------------------------- #
    def build(self) -> None:  # pragma: no cover - overridden
        pass

    def add_action(self, text: str, command: Callable[[], Any], *,
                   icon: str | None = None, kind: str = "ghost") -> w.Button:
        button = w.Button(self.header_actions, text, command, icon=icon, kind=kind,
                          bg=theme.BG, padx=9, pady=4)
        button.pack(side="right", padx=(6, 0))
        return button

    def add_action_widget(self, widget: tk.Widget) -> None:
        widget.pack(in_=self.header_actions, side="right", padx=(6, 0))

    def toast(self, message: str, level: str = "info") -> None:
        self.app.toast(message, level)

    # -- lifecycle --------------------------------------------------------- #
    def on_show(self) -> None:
        self._visible = True

    def on_hide(self) -> None:
        self._visible = False

    def poll(self) -> None:
        pass

    def feed(self, kind: str, data: Any, ts: float | None = None) -> None:
        pass

    def search(self, text: str) -> None:
        pass

    @property
    def visible(self) -> bool:
        return self._visible

    # -- small common widgets --------------------------------------------- #
    def stat_chip(self, parent: tk.Misc, caption: str, value: str = "0",
                  *, color: str = theme.TEXT, bg: str = theme.PANEL) -> tk.Label:
        box = tk.Frame(parent, bg=bg)
        box.pack(side="left", padx=(0, 18))
        tk.Label(box, text=caption.upper(), bg=bg, fg=theme.MUTED,
                 font=("Segoe UI Semibold", 7)).pack(anchor="w")
        val = tk.Label(box, text=value, bg=bg, fg=color,
                       font=theme.FONT_BOLD).pack(anchor="w")
        return box

    def toolbar(self, parent: tk.Misc | None = None) -> tk.Frame:
        bar = tk.Frame(parent or self.body, bg=theme.BG)
        bar.pack(fill="x", pady=(0, 8))
        return bar

    def card(self, parent: tk.Misc | None = None, title: str = "",
             subtitle: str = "", *, pad: int = 12) -> w.Card:
        return w.Card(parent or self.body, title, subtitle, pad=pad)
