"""Caplet / Plugin API — scriptable extensions like bettercap's caplets.

A caplet is a Python script with access to the Session object and event bus.
Can be loaded at startup, hot-reloaded, or triggered by events.

Example caplet (auto-deauth on new client):
```python
# caplets/auto_deauth.py
from kaizercap.core.caplets import Caplet

class AutoDeauth(Caplet):
    name = "auto_deauth"
    description = "Deauth unknown clients on association"

    def on_host_new(self, host):
        if not host.is_gateway and not host.is_self:
            bssid = self.session.info.gateway_mac   # the AP on a Wi-Fi LAN
            self.session.wifi_deauther.add_target(host.mac, bssid)
            self.session.wifi_deauther.start()
```
"""

from __future__ import annotations

import importlib.util
import os
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from .. import util
from .events import EventBus, K


@dataclass
class CapletMeta:
    name: str
    description: str = ""
    author: str = ""
    version: str = "1.0"
    on_load: Callable[["Caplet"], None] | None = None
    on_unload: Callable[["Caplet"], None] = None
    on_packet: Callable[["Caplet", Any], None] | None = None
    on_host_new: Callable[["Caplet", Any], None] | None = None
    on_host_update: Callable[["Caplet", Any], None] | None = None
    on_dns: Callable[["Caplet", dict], None] | None = None
    on_http: Callable[["Caplet", dict], None] | None = None
    on_credential: Callable[["Caplet", Any], None] | None = None
    on_mitm_start: Callable[["Caplet"], None] | None = None
    on_mitm_stop: Callable[["Caplet"], None] | None = None
    on_capture_start: Callable[["Caplet"], None] | None = None
    on_capture_stop: Callable[["Caplet"], None] | None = None


class Caplet:
    """Base class for caplets. Subclass and override event handlers."""

    name = "base"
    description = ""
    author = ""
    version = "1.0"

    def __init__(self, session: Any, bus: EventBus):
        self.session = session
        self.bus = bus
        self._loaded = False
        self._config: dict[str, Any] = {}

    def load(self) -> None:
        if self._loaded:
            return
        if hasattr(self, "on_load") and self.on_load:
            try:
                self.on_load(self)
            except Exception as exc:
                self.bus.log(f"Caplet {self.name} on_load failed: {exc}", "error")
        self._loaded = True

    def unload(self) -> None:
        if not self._loaded:
            return
        if hasattr(self, "on_unload") and self.on_unload:
            try:
                self.on_unload(self)
            except Exception as exc:
                self.bus.log(f"Caplet {self.name} on_unload failed: {exc}", "error")
        self._loaded = False

    def config(self, key: str, default: Any = None) -> Any:
        return self._config.get(key, default)

    def set_config(self, key: str, value: Any) -> None:
        self._config[key] = value

    # -- event hooks (override in subclass) --
    def on_packet(self, pkt: Any) -> None:
        pass

    def on_host_new(self, host: Any) -> None:
        pass

    def on_host_update(self, host: Any) -> None:
        pass

    def on_dns(self, entry: dict) -> None:
        pass

    def on_http(self, entry: dict) -> None:
        pass

    def on_credential(self, cred: Any) -> None:
        pass

    def on_mitm_start(self) -> None:
        pass

    def on_mitm_stop(self) -> None:
        pass

    def on_capture_start(self) -> None:
        pass

    def on_capture_stop(self) -> None:
        pass


class CapletManager:
    """Loads, manages, and dispatches events to caplets."""

    def __init__(self, session: Any, bus: EventBus, caplet_dir: str | None = None):
        self.session = session
        self.bus = bus
        self.caplet_dir = Path(caplet_dir or os.path.join(os.path.dirname(__file__), "..", "caplets"))
        self.caplets: dict[str, Caplet] = {}
        self._lock = threading.RLock()

    def discover(self) -> list[str]:
        """Return list of discoverable caplet module names."""
        if not self.caplet_dir.exists():
            return []
        names = []
        for f in self.caplet_dir.glob("*.py"):
            if f.name.startswith("_"):
                continue
            names.append(f.stem)
        return names

    def catalog(self) -> dict[str, str]:
        """Everything loadable, on disk or built in: name -> description."""
        out: dict[str, str] = {}
        for name in self.discover():
            out[name] = "file caplet"
        for name, cls in BUILTIN_CAPLETS.items():
            out.setdefault(name, getattr(cls, "description", ""))
        return out

    def _activate(self, name: str, caplet: "Caplet") -> bool:
        caplet.load()
        self.caplets[name] = caplet
        self.bus.log(f"Caplet loaded: {name} v{caplet.version}", "info")
        self.bus.emit(K.CAPLET, {"action": "load", "name": name})
        return True

    def load(self, name: str) -> bool:
        """Load a caplet by module name, falling back to the built-ins."""
        with self._lock:
            if name in self.caplets:
                return True
            path = self.caplet_dir / f"{name}.py"
            if not path.exists():
                cls = BUILTIN_CAPLETS.get(name)
                if cls is not None:
                    return self._activate(name, cls(self.session, self.bus))
                self.bus.log(f"Caplet not found: {name} ({path})", "error")
                return False
            try:
                spec = importlib.util.spec_from_file_location(f"kaizercap.caplets.{name}", path)
                if not spec or not spec.loader:
                    return False
                module = importlib.util.module_from_spec(spec)
                sys.modules[f"kaizercap.caplets.{name}"] = module
                spec.loader.exec_module(module)
                # Find Caplet subclass
                caplet_class = None
                for attr in dir(module):
                    obj = getattr(module, attr)
                    if isinstance(obj, type) and issubclass(obj, Caplet) and obj is not Caplet:
                        caplet_class = obj
                        break
                if not caplet_class:
                    self.bus.log(f"Caplet {name}: no Caplet subclass found", "error")
                    return False
                return self._activate(name, caplet_class(self.session, self.bus))
            except Exception as exc:
                self.bus.log(f"Caplet {name} load failed: {exc}", "error")
                return False

    def unload(self, name: str) -> bool:
        with self._lock:
            caplet = self.caplets.pop(name, None)
            if not caplet:
                return False
            caplet.unload()
            self.bus.log(f"Caplet unloaded: {name}", "info")
            self.bus.emit(K.CAPLET, {"action": "unload", "name": name})
            return True

    def reload(self, name: str) -> bool:
        self.unload(name)
        return self.load(name)

    def load_all(self) -> int:
        count = 0
        for name in self.discover():
            if self.load(name):
                count += 1
        return count

    def unload_all(self) -> None:
        for name in list(self.caplets.keys()):
            self.unload(name)

    def get(self, name: str) -> Optional[Caplet]:
        return self.caplets.get(name)

    def _snapshot(self) -> list[Caplet]:
        """Copy the live caplet list so load/unload cannot break a dispatch."""
        with self._lock:
            return list(self.caplets.values())

    # -- event dispatch --
    def dispatch_packet(self, pkt: Any) -> None:
        for caplet in self._snapshot():
            try:
                caplet.on_packet(pkt)
            except Exception:
                pass

    def dispatch_host_new(self, host: Any) -> None:
        for caplet in self._snapshot():
            try:
                caplet.on_host_new(host)
            except Exception:
                pass

    def dispatch_host_update(self, host: Any) -> None:
        for caplet in self._snapshot():
            try:
                caplet.on_host_update(host)
            except Exception:
                pass

    def dispatch_dns(self, entry: dict) -> None:
        for caplet in self._snapshot():
            try:
                caplet.on_dns(entry)
            except Exception:
                pass

    def dispatch_http(self, entry: dict) -> None:
        for caplet in self._snapshot():
            try:
                caplet.on_http(entry)
            except Exception:
                pass

    def dispatch_credential(self, cred: Any) -> None:
        for caplet in self._snapshot():
            try:
                caplet.on_credential(cred)
            except Exception:
                pass

    def dispatch_mitm_start(self) -> None:
        for caplet in self._snapshot():
            try:
                caplet.on_mitm_start()
            except Exception:
                pass

    def dispatch_mitm_stop(self) -> None:
        for caplet in self._snapshot():
            try:
                caplet.on_mitm_stop()
            except Exception:
                pass

    def dispatch_capture_start(self) -> None:
        for caplet in self._snapshot():
            try:
                caplet.on_capture_start()
            except Exception:
                pass

    def dispatch_capture_stop(self) -> None:
        for caplet in self._snapshot():
            try:
                caplet.on_capture_stop()
            except Exception:
                pass


# -- built-in example caplets --
class AutoDeauthCaplet(Caplet):
    """Deauth unknown clients when they associate.

    The deauth frame needs the *access point* BSSID as its second address, not
    the client's own IP. On a typical Wi-Fi LAN the gateway MAC is the AP, so
    that is used; if it is not known yet the event is skipped rather than
    queued with a bogus address.
    """

    name = "auto_deauth"
    description = "Automatically deauthenticate clients that associate to monitored APs"
    version = "1.1"

    def _bssid(self) -> str:
        info = getattr(self.session, "info", None)
        raw = getattr(info, "gateway_mac", "") if info else ""
        bssid = util.mac_norm(raw)
        if len(util.mac_clean(bssid)) != 12:
            return ""
        if bssid in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return ""
        try:
            if int(bssid[:2], 16) & 1:   # multicast bit: never a valid BSSID
                return ""
        except ValueError:
            return ""
        return bssid

    def on_host_new(self, host):
        if not host.mac or host.is_self or host.is_gateway:
            return
        deauther = getattr(self.session, "wifi_deauther", None)
        if not deauther:
            return
        bssid = self._bssid()
        if not bssid:
            self.bus.log("Auto-deauth: AP BSSID unknown - skipping "
                         f"{host.mac}", "warn")
            return
        deauther.add_target(host.mac, bssid)
        if not deauther.running:
            deauther.start()
        self.bus.log(f"Auto-deauth: {host.mac} ({host.ip}) on {bssid}", "warn")


class DNSLoggerCaplet(Caplet):
    """Log all DNS queries to a file."""

    name = "dns_logger"
    description = "Log DNS queries to rotating file"
    version = "1.0"

    def __init__(self, session, bus):
        super().__init__(session, bus)
        self._fh = None
        self._path = ""

    def on_load(self, caplet):
        path = caplet.config("path", "dns_log.txt")
        self._path = path
        try:
            self._fh = open(path, "a", encoding="utf-8", buffering=1)
            self.bus.log(f"DNS logger writing to {path}", "info")
        except Exception as exc:
            self.bus.log(f"DNS logger failed to open {path}: {exc}", "error")

    def on_unload(self, caplet):
        if self._fh:
            self._fh.close()
            self._fh = None

    def on_dns(self, entry):
        if self._fh and entry.get("spoofed_to"):
            self._fh.write(f"{entry['time']} {entry['src']} -> {entry['query']} = {entry['spoofed_to']}\n")


class HTTPTitleLoggerCaplet(Caplet):
    """Log HTTP page titles."""

    name = "http_title_logger"
    description = "Log HTTP page titles and URLs"
    version = "1.0"

    def on_http(self, entry):
        if entry.get("title"):
            self.bus.log(f"HTTP: {entry['src']} -> {entry['url']} [{entry['title']}]", "info")


class CredentialAlertCaplet(Caplet):
    """Alert on credential capture."""

    name = "cred_alert"
    description = "Emit loud alert when credentials are captured"
    version = "1.0"

    def on_credential(self, cred):
        self.bus.alert("CREDENTIAL CAPTURED",
                       f"{cred.proto} {cred.src} -> {cred.dst}: {cred.username}:{cred.password}",
                       "error")


# Auto-register built-ins
BUILTIN_CAPLETS = {
    "auto_deauth": AutoDeauthCaplet,
    "dns_logger": DNSLoggerCaplet,
    "http_title_logger": HTTPTitleLoggerCaplet,
    "cred_alert": CredentialAlertCaplet,
}


def register_builtin(name: str, cls: type[Caplet]) -> None:
    BUILTIN_CAPLETS[name] = cls


def create_builtin(name: str, session, bus) -> Optional[Caplet]:
    cls = BUILTIN_CAPLETS.get(name)
    if cls:
        return cls(session, bus)
    return None


__all__ = [
    "Caplet", "CapletManager", "CapletMeta",
    "register_builtin", "create_builtin",
    "AutoDeauthCaplet", "DNSLoggerCaplet", "HTTPTitleLoggerCaplet", "CredentialAlertCaplet",
]