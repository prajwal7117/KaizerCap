"""Thread-safe event plumbing between the capture engine and the GUI.

The GUI never touches scapy objects directly. Everything crosses the boundary as
an :class:`Event` carrying a plain dict, which keeps Tk isolated on the main
thread and makes the engine usable headless.
"""

from __future__ import annotations

import queue
import threading
import time
import traceback
from dataclasses import dataclass, field
from typing import Any, Callable


class K:
    """Event kinds. Short strings keep the queue cheap."""

    LOG = "log"            # {"level": str, "msg": str}
    HOST = "host"          # host object dict
    PACKET = "packet"      # dissected packet dict
    CRED = "cred"          # credential dict
    DNS = "dns"            # {"query": str, "src": str, "spoofed_to": str|None}
    STATS = "stats"        # counters dict
    STATE = "state"        # {"running": bool, "what": str}
    ALERT = "alert"        # {"level": str, "title": str, "msg": str}
    RULE = "rule"          # rules changed
    SCAN = "scan"          # {"ip": str, "port": int, "state": str, "banner": str}
    WIFI = "wifi"          # wifi scan result
    WEB = "web"            # web-activity session dict
    AUTO = "auto"          # autopilot status dict
    CAPLET = "caplet"      # {"action": "load"|"unload", "name": str}


@dataclass
class Event:
    kind: str
    data: Any = None
    ts: float = field(default_factory=time.time)
    seq: int = 0


class EventBus:
    def __init__(self, maxsize: int = 50000):
        self._q: queue.Queue[Event] = queue.Queue(maxsize=maxsize)
        self._subs: dict[str, list[Callable[[Event], None]]] = {}
        self._lock = threading.Lock()
        self._seq = 0
        self.dropped = 0

    # -- producer side ---------------------------------------------------- #
    def emit(self, kind: str, data: Any = None) -> None:
        """Enqueue only. Consumers (the Tk pump) dispatch on the main thread."""
        with self._lock:
            self._seq += 1
            ev = Event(kind=kind, data=data, seq=self._seq)
        try:
            self._q.put_nowait(ev)
        except queue.Full:
            self.dropped += 1

    def log(self, msg: str, level: str = "info") -> None:
        self.emit(K.LOG, {"level": level, "msg": msg})

    def alert(self, title: str, msg: str, level: str = "warn") -> None:
        self.emit(K.ALERT, {"level": level, "title": title, "msg": msg})

    # -- consumer side ---------------------------------------------------- #
    def subscribe(self, kind: str, fn: Callable[[Event], None]) -> Callable[[], None]:
        with self._lock:
            self._subs.setdefault(kind, []).append(fn)

        def unsubscribe() -> None:
            with self._lock:
                try:
                    self._subs.get(kind, []).remove(fn)
                except ValueError:
                    pass

        return unsubscribe

    def drain(self, max_events: int = 2000) -> list[Event]:
        out: list[Event] = []
        for _ in range(max_events):
            try:
                out.append(self._q.get_nowait())
            except queue.Empty:
                break
        return out

    def qsize(self) -> int:
        return self._q.qsize()
