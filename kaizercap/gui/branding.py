"""Branding assets and the About window.

The real artwork supplied for the project is used directly: the transparent
emblem and the dark wordmark are loaded as PNGs and scaled with Tk's integer
``zoom``/``subsample`` pair, so the application never needs Pillow at runtime.
"""

from __future__ import annotations

import os
import sys
import tkinter as tk
from typing import Any

from .. import APP_CREDIT, APP_NAME, APP_TAGLINE, AUTHOR, __version__, util
from . import theme
from .widgets import Button


# --------------------------------------------------------------------------- #
# asset discovery
# --------------------------------------------------------------------------- #
def assets_dir() -> str:
    candidates = []
    here = os.path.dirname(os.path.abspath(__file__))
    # installed/deployed locations
    candidates.append(os.path.join(os.path.dirname(os.path.dirname(here)), "assets"))
    base = getattr(sys, "_MEIPASS", "")
    if base:
        candidates.append(os.path.join(base, "assets"))
        candidates.append(os.path.join(base, "kaizercap", "assets"))
    # repo-relative and cwd-relative fallbacks
    candidates.append(os.path.join(os.getcwd(), "assets"))
    candidates.append(os.path.join(here, "assets"))
    for path in candidates:
        if path and os.path.isdir(path):
            return path
    return candidates[0]


def asset(name: str) -> str:
    path = os.path.join(assets_dir(), name)
    return path if os.path.exists(path) else ""


def _load(name: str, zoom: int = 1, subsample: int = 1) -> tk.PhotoImage | None:
    path = asset(name)
    if not path:
        return None
    try:
        image = tk.PhotoImage(file=path)
        if zoom > 1:
            image = image.zoom(zoom)
        if subsample > 1:
            image = image.subsample(subsample)
        return image
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# window icon
# --------------------------------------------------------------------------- #
def apply_branding(root: tk.Misc) -> None:
    """Set the window/taskbar icon from ``assets/``."""
    ico = asset("logo.ico")
    if ico:
        try:
            root.iconbitmap(default=ico)
            return
        except Exception:
            pass
    photo = _load("logo-64.png")
    if photo is not None:
        try:
            root.iconphoto(True, photo)
            root._kaizercap_icon = photo  # type: ignore[attr-defined]
        except Exception:
            pass


# --------------------------------------------------------------------------- #
# navigation lockup
# --------------------------------------------------------------------------- #
class Brand:
    """Holds the scaled images so Tk does not garbage-collect them."""

    def __init__(self, root: tk.Misc):
        # 64x80 -> 48x60 ; 806x300 -> 40x107
        self.logo = _load("logo-64.png", zoom=3, subsample=4)
        self.wordmark = _load("wordmark-dark.png", zoom=2, subsample=15)
        self.emblem = _load("logo-256.png", subsample=2)
        self.full = _load("logo.png", subsample=3)

    def build(self, parent: tk.Misc, *, bg: str = theme.NAV) -> tk.Frame:
        frame = tk.Frame(parent, bg=bg)
        if self.logo is not None:
            label = tk.Label(frame, image=self.logo, bg=bg, bd=0,
                             highlightthickness=0)
            label.image = self.logo  # type: ignore[attr-defined]
            label.pack(side="left", padx=(0, 8))
        if self.wordmark is not None:
            label = tk.Label(frame, image=self.wordmark, bg=bg, bd=0,
                             highlightthickness=0)
            label.image = self.wordmark  # type: ignore[attr-defined]
            label.pack(side="left")
        else:
            tk.Label(frame, text=APP_NAME, bg=bg, fg=theme.TEXT,
                     font=("Segoe UI Semibold", 17)).pack(side="left")
        return frame


def fallback_emblem(parent: tk.Misc, size: int = 64,
                    bg: str = theme.BG_DEEP) -> tk.Canvas:
    """A spider mark drawn with the same vector system as the nav icons."""
    from .icons import Icon
    return Icon(parent, "spider", size, theme.GREEN, bg)


# --------------------------------------------------------------------------- #
# about
# --------------------------------------------------------------------------- #
def _system_rows() -> list[tuple[str, str, str]]:
    ok_npcap, npcap_why = util.npcap_available()
    admin = util.is_admin()
    try:
        import platform
        py = platform.python_version()
    except Exception:
        py = sys.version.split()[0]
    scapy = "installed" if util.scapy_available() else "missing"
    return [
        ("python", py, theme.TEXT),
        ("scapy", scapy, theme.TEXT if scapy == "installed" else theme.RED),
        ("npcap", "ready" if ok_npcap else "missing", theme.GREEN if ok_npcap else theme.ORANGE),
        ("elevation", "administrator" if admin else "standard user",
         theme.GREEN if admin else theme.ORANGE),
        ("platform", sys.platform, theme.TEXT_DIM),
    ]


class AboutWindow(tk.Toplevel):
    def __init__(self, parent: tk.Misc, brand: Brand | None = None):
        super().__init__(parent)
        self.title(f"About {APP_NAME}")
        self.configure(bg=theme.BG)
        self.resizable(False, False)
        try:
            self.transient(parent.winfo_toplevel())
        except Exception:
            pass
        self._brand = brand or Brand(self)

        outer = tk.Frame(self, bg=theme.BG)
        outer.pack(fill="both", expand=True)

        # header --------------------------------------------------------- #
        head = tk.Frame(outer, bg=theme.NAV)
        head.pack(fill="x")
        lock = self._brand.build(head, bg=theme.NAV)
        lock.pack(side="left", padx=18, pady=12)
        tk.Label(head, text=f"v{__version__}", bg=theme.NAV, fg=theme.GREEN,
                 font=theme.FONT_BOLD_SM).pack(side="right", padx=18)

        body = tk.Frame(outer, bg=theme.BG)
        body.pack(fill="both", expand=True, padx=22, pady=18)

        left = tk.Frame(body, bg=theme.BG_DEEP, highlightthickness=1,
                        highlightbackground=theme.BORDER)
        left.pack(side="left", fill="y", padx=(0, 18))
        if self._brand.emblem is not None:
            image = tk.Label(left, image=self._brand.emblem, bg=theme.BG_DEEP,
                             bd=0)
            image.image = self._brand.emblem  # type: ignore[attr-defined]
            image.pack(padx=18, pady=18)
        else:
            fallback_emblem(left, 128).pack(padx=18, pady=18)
        tk.Label(left, text=APP_CREDIT, bg=theme.BG_DEEP, fg=theme.TEXT_DIM,
                 font=theme.FONT_BOLD_SM).pack(padx=16, pady=(0, 16))

        right = tk.Frame(body, bg=theme.BG)
        right.pack(side="left", fill="both", expand=True)
        tk.Label(right, text=APP_NAME, bg=theme.BG, fg=theme.TEXT,
                 font=("Segoe UI Semibold", 24), anchor="w").pack(fill="x")
        tk.Label(right, text=APP_TAGLINE, bg=theme.BG, fg=theme.GREEN,
                 font=theme.FONT_BOLD_SM, anchor="w").pack(fill="x", pady=(0, 2))
        tk.Label(right, text=f"By {AUTHOR}", bg=theme.BG, fg=theme.TEXT_DIM,
                 font=theme.FONT_UI_SM, anchor="w").pack(fill="x")

        text = (
            "An automatic LAN workbench: it finds the interface, sweeps the "
            "subnet, identifies devices and starts passive interception without "
            "a setup wizard.\n\n"
            "Watch cleartext HTTP requests, HTTPS server names and DNS lookups "
            "as they happen. Redirect domains, rewrite responses, capture "
            "credentials, scan ports, inspect every packet and export a pcap or "
            "an HTML report.\n\n"
            "Windows-first. Npcap and Administrator are required for capture "
            "and ARP interception; everything else degrades to read-only recon."
        )
        tk.Label(right, text=text, bg=theme.BG, fg=theme.TEXT_DIM,
                 font=theme.FONT_UI_SM, justify="left", anchor="w",
                 wraplength=470).pack(fill="x", pady=(12, 12))

        tk.Frame(right, bg=theme.BORDER, height=1).pack(fill="x", pady=(0, 8))
        for name, value, color in _system_rows():
            row = tk.Frame(right, bg=theme.BG)
            row.pack(fill="x", pady=1)
            tk.Label(row, text=name, bg=theme.BG, fg=theme.MUTED, width=10,
                     anchor="w", font=theme.FONT_UI_XS).pack(side="left")
            tk.Label(row, text=value, bg=theme.BG, fg=color,
                     anchor="w", font=theme.FONT_UI_SM).pack(side="left")

        foot = tk.Frame(outer, bg=theme.PANEL)
        foot.pack(fill="x")
        tk.Label(foot, text="KaizerCap · built for Windows · Npcap required for "
                            "capture and interception",
                 bg=theme.PANEL, fg=theme.MUTED, font=theme.FONT_UI_XS
                 ).pack(side="left", padx=18, pady=10)
        Button(foot, "Close", self.destroy, kind="accent", bg=theme.PANEL
               ).pack(side="right", padx=14, pady=8)
        Button(foot, "Copy version", self._copy, kind="ghost", bg=theme.PANEL
               ).pack(side="right", padx=4, pady=8)

        self.bind("<Escape>", lambda e: self.destroy())
        self.protocol("WM_DELETE_WINDOW", self.destroy)
        self.after(20, self._center)
        try:
            self.grab_set()
        except Exception:
            pass

    def _copy(self) -> None:
        try:
            self.clipboard_clear()
            self.clipboard_append(f"{APP_NAME} {__version__} by {AUTHOR}")
        except Exception:
            pass

    def _center(self) -> None:
        try:
            self.update_idletasks()
            top = self.master.winfo_toplevel()
            x = top.winfo_rootx() + (top.winfo_width() - self.winfo_width()) // 2
            y = top.winfo_rooty() + (top.winfo_height() - self.winfo_height()) // 3
            self.geometry(f"+{max(20, x)}+{max(20, y)}")
        except Exception:
            pass


def show_about(parent: tk.Misc, brand: Brand | None = None) -> None:
    AboutWindow(parent, brand)
