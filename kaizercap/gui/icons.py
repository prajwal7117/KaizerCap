"""Canvas-drawn vector icons.

No emoji, no icon font, no external image: every glyph is a few Canvas
primitives on a 24x24 grid. That keeps the UI crisp at any DPI and means the
application still looks right on a machine with no extra fonts installed.
"""

from __future__ import annotations

import tkinter as tk
from typing import Callable

NAMES = {
    "terminal", "lan", "web", "globe", "capture", "key", "radar", "settings",
    "eye", "shield", "filter", "search", "trash", "download", "copy", "play",
    "stop", "pause", "chevron-down", "chevron-up", "chevron-right", "chevron-left",
    "spider", "wifi", "radiation", "plus", "close", "refresh", "power",
    "ethernet", "target", "bug", "lock", "save", "file", "check", "alert",
    "info", "link", "external", "database", "code", "monitor", "arrow-right",
    "arrow-left", "sort", "spark", "user", "clock", "upload",
}


class Icon(tk.Canvas):
    def __init__(self, parent: tk.Misc, name: str = "terminal", size: int = 22,
                 color: str = "#adb5bd", bg: str | None = None, *, pad: int = 1,
                 width: float | None = None):
        super().__init__(parent, width=size, height=size, bg=bg or _bg(parent),
                         highlightthickness=0, bd=0, takefocus=0)
        self.name = name if name in NAMES else "terminal"
        self.size = size
        self.color = color
        self.pad = pad
        self.line_width = width
        self.render()

    def configure_icon(self, *, name: str | None = None, color: str | None = None,
                       size: int | None = None) -> None:
        if name is not None and name in NAMES:
            self.name = name
        if color is not None:
            self.color = color
        if size is not None:
            self.size = size
            self.configure(width=size, height=size)
        self.render()

    def render(self) -> None:
        self.delete("all")
        s = self.size
        pad = self.pad
        scale = (s - pad * 2) / 24.0
        self._scale = scale
        self._off = pad
        w = self.line_width if self.line_width is not None else max(1.2, s * 0.075)
        # NB: never assign self._lw - Tkinter stores the widget's Tcl path
        # name there, and clobbering it makes every later canvas call fail
        # with 'invalid command name "<float>"'.
        self._lw = float(w)
        fn: Callable | None = getattr(self, "_i_" + self.name.replace("-", "_"), None)
        if fn is None:
            fn = self._i_terminal
        fn()

    # -- primitives ------------------------------------------------------- #
    def _p(self, *vals: float) -> tuple[float, ...]:
        sc, off = self._scale, self._off
        return tuple(off + v * sc for v in vals)

    def _line(self, *vals: float, fill: str | None = None, w: float | None = None,
              smooth: bool = False) -> int:
        return self.create_line(*self._p(*vals), fill=fill or self.color,
                                width=w or self._lw, capstyle="round",
                                joinstyle="round", smooth=smooth)

    def _poly(self, *vals: float, fill: str | None = None, outline: str = "") -> int:
        return self.create_polygon(*self._p(*vals), fill=fill or self.color,
                                   outline=outline)

    def _oval(self, *vals: float, fill: str | None = None, outline: str = "",
              w: float | None = None) -> int:
        return self.create_oval(*self._p(*vals), fill=fill or "",
                                outline=outline or self.color, width=w or self._lw)

    def _rect(self, *vals: float, fill: str | None = None, outline: str = "",
              w: float | None = None) -> int:
        return self.create_rectangle(*self._p(*vals), fill=fill or "",
                                     outline=outline or self.color, width=w or self._lw)

    def _arc(self, *vals: float, start: float = 0, extent: float = 90,
             style: str = "arc", w: float | None = None) -> int:
        return self.create_arc(*self._p(*vals), start=start, extent=extent,
                               style=style, outline=self.color, width=w or self._lw)

    def _dot(self, x: float, y: float, r: float = 1.2, fill: str | None = None) -> int:
        return self._oval(x - r, y - r, x + r, y + r, fill=fill or self.color,
                          outline=fill or self.color)

    # -- icons ------------------------------------------------------------ #
    def _i_terminal(self) -> None:
        self._rect(3, 4, 21, 20, w=self._lw)
        self._line(7, 9, 10, 12, 7, 15)
        self._line(12.5, 15, 17, 15)

    def _i_lan(self) -> None:
        self._line(12, 7, 12, 12, 5, 17)
        self._line(12, 12, 19, 17)
        self._dot(12, 5.5, 2.2)
        self._dot(5, 18.5, 2.2)
        self._dot(19, 18.5, 2.2)

    def _i_web(self) -> None:
        self._oval(4, 4, 20, 20, w=self._lw)
        self._oval(8.2, 4, 15.8, 20, w=self._lw * 0.85)
        self._line(4.3, 12, 19.7, 12, w=self._lw * 0.85)
        self._line(5.2, 8, 18.8, 8, w=self._lw * 0.7)
        self._line(5.2, 16, 18.8, 16, w=self._lw * 0.7)

    def _i_globe(self) -> None:
        self._i_web()

    def _i_capture(self) -> None:
        self._rect(3, 5, 21, 19, w=self._lw)
        self._line(5, 12, 8, 12, 10, 7.5, 13, 16.5, 15.2, 12, 19, 12)

    def _i_key(self) -> None:
        self._oval(4.5, 4.5, 12, 12, w=self._lw)
        self._line(10.6, 10.6, 19.5, 19.5)
        self._line(15.5, 15.5, 18, 13)
        self._line(18, 18, 20.5, 15.5)

    def _i_radar(self) -> None:
        self._arc(3, 3, 21, 21, start=205, extent=130, w=self._lw)
        self._arc(7, 7, 17, 17, start=205, extent=130, w=self._lw * 0.85)
        self._line(12, 12, 19.5, 6.5)
        self._dot(19.5, 6.5, 1.5)

    def _i_settings(self) -> None:
        for y, x in ((7, 9), (12, 15), (17, 10)):
            self._line(3.5, y, 20.5, y, w=self._lw * 0.85)
            self._dot(x, y, 2.0, fill=_bg(self))

    def _i_eye(self) -> None:
        self._oval(3, 7, 21, 17, w=self._lw)
        self._oval(9, 9, 15, 15, w=self._lw * 0.9)
        self._dot(12, 12, 1.2)

    def _i_shield(self) -> None:
        self._poly(12, 3, 20, 6, 20, 12, 12, 21, 4, 12, 4, 6, outline=self.color)
        self._line(8, 12, 11, 15, 16.5, 9)

    def _i_filter(self) -> None:
        self._poly(3, 5, 21, 5, 14, 12.5, 14, 20, 10, 18, 10, 12.5, outline=self.color)

    def _i_search(self) -> None:
        self._oval(4, 4, 15, 15, w=self._lw)
        self._line(13.5, 13.5, 20, 20)

    def _i_trash(self) -> None:
        self._line(4, 7, 20, 7)
        self._line(9, 7, 9, 4, 15, 4, 15, 7)
        self._line(6.3, 7, 7.5, 21, 16.5, 21, 17.7, 7)
        self._line(10, 11, 10, 18, w=self._lw * 0.8)
        self._line(14, 11, 14, 18, w=self._lw * 0.8)

    def _i_download(self) -> None:
        self._line(12, 3, 12, 15)
        self._line(8, 11, 12, 15, 16, 11)
        self._line(5, 17, 5, 20, 19, 20, 19, 17)

    def _i_upload(self) -> None:
        self._line(12, 15, 12, 3)
        self._line(8, 7, 12, 3, 16, 7)
        self._line(5, 17, 5, 20, 19, 20, 19, 17)

    def _i_copy(self) -> None:
        self._rect(8, 8, 20, 20, w=self._lw)
        self._line(4, 16, 4, 4, 16, 4)

    def _i_play(self) -> None:
        self._poly(8, 5, 20, 12, 8, 19)

    def _i_stop(self) -> None:
        self._rect(6, 6, 18, 18, fill=self.color, outline=self.color)

    def _i_pause(self) -> None:
        self._rect(8, 5, 11, 19, fill=self.color, outline=self.color)
        self._rect(14, 5, 17, 19, fill=self.color, outline=self.color)

    def _i_chevron_down(self) -> None:
        self._line(6, 9, 12, 15, 18, 9)

    def _i_chevron_up(self) -> None:
        self._line(6, 15, 12, 9, 18, 15)

    def _i_chevron_right(self) -> None:
        self._line(9, 6, 15, 12, 9, 18)

    def _i_chevron_left(self) -> None:
        self._line(15, 6, 9, 12, 15, 18)

    def _i_arrow_right(self) -> None:
        self._line(3, 12, 20, 12)
        self._line(14, 6, 20, 12, 14, 18)

    def _i_arrow_left(self) -> None:
        self._line(21, 12, 4, 12)
        self._line(10, 6, 4, 12, 10, 18)

    def _i_spider(self) -> None:
        self._oval(8.5, 9, 15.5, 18, w=self._lw)
        self._oval(10, 4.5, 14, 8.5, w=self._lw * 0.9)
        for sx, sy, ex, ey in ((8.5, 11, 3.5, 7), (8.5, 14, 3, 15), (8.5, 16, 4, 20),
                               (15.5, 11, 20.5, 7), (15.5, 14, 21, 15), (15.5, 16, 20, 20),
                               (10, 9.2, 7, 4), (14, 9.2, 17, 4)):
            self._line(sx, sy, ex, ey, w=self._lw * 0.75)
        self._dot(11, 6.2, 0.6)
        self._dot(13, 6.2, 0.6)

    def _i_wifi(self) -> None:
        self._arc(3, 5, 21, 23, start=35, extent=110, w=self._lw)
        self._arc(6.5, 9, 17.5, 20, start=40, extent=100, w=self._lw * 0.85)
        self._arc(9.5, 13, 14.5, 19, start=45, extent=90, w=self._lw * 0.8)
        self._dot(12, 18.5, 1.4)

    def _i_radiation(self) -> None:
        self._dot(12, 12, 1.5)
        self._arc(5, 2, 19, 16, start=60, extent=60, w=self._lw * 1.5)
        self._arc(5, 8, 19, 22, start=180, extent=60, w=self._lw * 1.5)
        self._arc(1.5, 8, 12.5, 22, start=300, extent=60, w=self._lw * 1.5)

    def _i_plus(self) -> None:
        self._line(12, 4, 12, 20)
        self._line(4, 12, 20, 12)

    def _i_close(self) -> None:
        self._line(5, 5, 19, 19)
        self._line(19, 5, 5, 19)

    def _i_refresh(self) -> None:
        self._arc(4, 4, 20, 20, start=35, extent=300, w=self._lw)
        self._poly(18, 2, 22, 8, 15, 8)

    def _i_power(self) -> None:
        self._arc(5, 6, 19, 22, start=40, extent=280, w=self._lw)
        self._line(12, 2.5, 12, 11.5)

    def _i_ethernet(self) -> None:
        self._rect(4, 9, 20, 17, w=self._lw)
        self._line(8, 9, 8, 4)
        self._line(12, 9, 12, 4)
        self._line(16, 9, 16, 4)
        self._line(8, 13, 8, 15)
        self._line(16, 13, 16, 15)

    def _i_target(self) -> None:
        self._oval(4, 4, 20, 20, w=self._lw)
        self._oval(8, 8, 16, 16, w=self._lw * 0.9)
        self._dot(12, 12, 1.4)
        self._line(12, 2, 12, 5)
        self._line(12, 19, 12, 22)
        self._line(2, 12, 5, 12)
        self._line(19, 12, 22, 12)

    def _i_bug(self) -> None:
        self._oval(8, 8, 16, 19, w=self._lw)
        self._oval(10, 4, 14, 8, w=self._lw * 0.9)
        for sx, sy, ex, ey in ((8, 11, 4, 8), (8, 14, 3, 14), (8, 17, 4, 20),
                               (16, 11, 20, 8), (16, 14, 21, 14), (16, 17, 20, 20)):
            self._line(sx, sy, ex, ey, w=self._lw * 0.8)

    def _i_lock(self) -> None:
        self._rect(5, 10, 19, 21, w=self._lw)
        self._arc(8, 3, 16, 15, start=0, extent=180, w=self._lw * 0.9)
        self._dot(12, 15, 1.2)
        self._line(12, 16, 12, 18, w=self._lw * 0.8)

    def _i_save(self) -> None:
        self._rect(4, 4, 20, 20, w=self._lw)
        self._rect(8, 4, 16, 10, w=self._lw * 0.85)
        self._line(9, 13, 9, 18, 15, 18, 15, 13)

    def _i_file(self) -> None:
        self._poly(6, 3, 15, 3, 19, 7, 19, 21, 6, 21, outline=self.color)
        self._line(15, 3, 15, 7, 19, 7)

    def _i_check(self) -> None:
        self._line(5, 12, 10, 17, 19, 7)

    def _i_alert(self) -> None:
        self._poly(12, 3, 21, 20.5, 3, 20.5, outline=self.color)
        self._line(12, 8, 12, 14)
        self._dot(12, 17.5, 1.0)

    def _i_info(self) -> None:
        self._oval(4, 4, 20, 20, w=self._lw)
        self._dot(12, 8, 1.0)
        self._line(12, 11, 12, 17)

    def _i_link(self) -> None:
        self._arc(2, 8, 12, 18, start=300, extent=230, w=self._lw)
        self._arc(12, 6, 22, 16, start=120, extent=230, w=self._lw)
        self._line(9, 12, 15, 12)

    def _i_external(self) -> None:
        self._line(13, 4, 20, 4, 20, 11)
        self._line(20, 4, 10, 14)
        self._line(8, 6, 5, 6, 5, 20, 19, 20, 19, 17)

    def _i_database(self) -> None:
        self._oval(5, 3, 19, 8, w=self._lw)
        self._line(5, 5.5, 5, 18.5)
        self._line(19, 5.5, 19, 18.5)
        self._arc(5, 15, 19, 21, start=180, extent=180, w=self._lw)
        self._arc(5, 9, 19, 15, start=180, extent=180, w=self._lw)

    def _i_code(self) -> None:
        self._line(8, 7, 3, 12, 8, 17)
        self._line(16, 7, 21, 12, 16, 17)
        self._line(13.5, 5, 10.5, 19, w=self._lw * 0.8)

    def _i_monitor(self) -> None:
        self._rect(3, 4, 21, 16, w=self._lw)
        self._line(9, 20, 15, 20)
        self._line(12, 16, 12, 20)

    def _i_sort(self) -> None:
        self._line(7, 4, 7, 20)
        self._line(4, 7, 7, 4, 10, 7)
        self._line(17, 20, 17, 4)
        self._line(14, 17, 17, 20, 20, 17)

    def _i_spark(self) -> None:
        self._line(12, 3, 12, 21, w=self._lw * 0.8)
        self._line(3, 12, 21, 12, w=self._lw * 0.8)
        self._line(6, 6, 18, 18, w=self._lw * 0.7)
        self._line(18, 6, 6, 18, w=self._lw * 0.7)
        self._dot(12, 12, 1.6)

    def _i_user(self) -> None:
        self._oval(8, 4, 16, 12, w=self._lw)
        self._arc(4, 13, 20, 27, start=0, extent=180, w=self._lw)

    def _i_clock(self) -> None:
        self._oval(4, 4, 20, 20, w=self._lw)
        self._line(12, 7, 12, 12, 16, 14)

    # -- fallback --------------------------------------------------------- #
    def _i_terminal_default(self) -> None:
        self._i_terminal()


def _bg(widget: tk.Misc) -> str:
    try:
        return widget.cget("bg")
    except Exception:
        return "#262d35"


def make_icon(parent: tk.Misc, name: str, size: int = 22, color: str = "#adb5bd",
              bg: str | None = None, **kw) -> Icon:
    return Icon(parent, name, size, color, bg, **kw)
