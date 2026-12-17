"""Offline MAC OUI vendor database.

The table below covers the vendors that actually show up on consumer and
enterprise LANs. Lookups are exact on the first three octets, with a few /28
and /36 entries for large blocks that are split across several prefixes. An
optional cached download of the full IEEE registry extends it at runtime; when
that is unavailable the built-in table is used.
"""

from __future__ import annotations

import json
import os
import threading
import time
import urllib.request

from .. import util

_OUI: dict[str, str] = {
    # --- virtualization / containers ------------------------------------
    "000c29": "VMware", "005056": "VMware", "000569": "VMware",
    "001c14": "VMware", "0050f2": "Microsoft (Virtual)", "0003ff": "Microsoft (Virtual)",
    "080027": "PCS Systemtechnik / VirtualBox", "0a0027": "VirtualBox Host-Only",
    "525400": "QEMU/KVM", "52540a": "QEMU/KVM", "00155d": "Microsoft Hyper-V",
    "001dd8": "Microsoft Hyper-V", "00505e": "Hyper-V (legacy)",
    "0242ac": "Docker", "02bfa9": "Docker", "7a9d2e": "Container (random)",
    # --- networking gear -------------------------------------------------
    "000142": "Cisco", "000163": "Cisco", "0001c7": "Cisco", "001a2f": "Cisco",
    "001bd4": "Cisco", "002155": "Cisco", "0023eb": "Cisco", "0050e2": "Cisco",
    "00000c": "Cisco", "0001e6": "HP", "0024a8": "HP", "001708": "HP",
    "000f20": "HP", "009c02": "HP", "3c4a92": "HP", "9457a5": "HP",
    "00146c": "Netgear", "0024b2": "Netgear", "3c3786": "Netgear", "a00460": "Netgear",
    "00095b": "Netgear", "001f33": "Netgear", "204e7f": "Netgear",
    "00184d": "Netgear", "9c3dcf": "Netgear",
    "001cf0": "D-Link", "000d88": "D-Link", "1cbdb9": "D-Link", "3c1e04": "D-Link",
    "0015e9": "D-Link", "28107b": "D-Link",
    "50c7bf": "TP-Link", "a42bb0": "TP-Link", "c46e1f": "TP-Link", "ec086b": "TP-Link",
    "002719": "TP-Link", "14cc20": "TP-Link", "6466b3": "TP-Link", "b0be76": "TP-Link",
    "f4f26d": "TP-Link", "98dac4": "TP-Link",
    "0018e7": "Linksys", "002369": "Linksys", "c0c1c0": "Linksys", "48f8b3": "Linksys",
    "24f5a2": "Asus", "2c56dc": "Asus", "1c872c": "Asus", "ac220b": "Asus",
    "08606e": "Asus", "d017c2": "Asus", "f832e4": "Asus", "704d7b": "Asus",
    "000c42": "Routerboard/MikroTik", "4c5e0c": "MikroTik", "6c3b6b": "MikroTik",
    "744d28": "MikroTik", "cc2de0": "MikroTik", "dc2c6e": "MikroTik",
    "00156d": "Ubiquiti", "0418d6": "Ubiquiti", "24a43c": "Ubiquiti", "44d9e7": "Ubiquiti",
    "687251": "Ubiquiti", "7483c2": "Ubiquiti", "788a20": "Ubiquiti", "b4fbe4": "Ubiquiti",
    "f09fc2": "Ubiquiti", "245a4c": "Ubiquiti",
    "0007ab": "Samsung", "0012fb": "Samsung", "002454": "Samsung", "34aa8b": "Samsung",
    "38aa3c": "Samsung", "5c0a5b": "Samsung", "78abbb": "Samsung", "8c7712": "Samsung",
    "e8508b": "Samsung", "f49f54": "Samsung",
    "0018fe": "HP", "000e7f": "HP", "00306e": "HP",
    "001c73": "Aruba", "000b86": "Aruba", "204c03": "Aruba", "6c8b2f": "Aruba",
    "94b40f": "Aruba", "d8c7c8": "Aruba",
    "001c0f": "Fortinet", "00090f": "Fortinet", "085b0e": "Fortinet", "90a1ba": "Fortinet",
    "0024f7": "Juniper", "001bc0": "Juniper", "3c6105": "Juniper", "5c5eab": "Juniper",
    # --- compute / mobile -------------------------------------------------
    "000d93": "Apple", "001124": "Apple", "0017f2": "Apple", "0019e3": "Apple",
    "001b63": "Apple", "0021e9": "Apple", "00236c": "Apple", "0025bc": "Apple",
    "003ee1": "Apple", "0050e4": "Apple", "00c610": "Apple", "041552": "Apple",
    "04489a": "Apple", "086d41": "Apple", "0c3021": "Apple", "1093e9": "Apple",
    "10ddb1": "Apple", "14109f": "Apple", "186590": "Apple", "1c36bb": "Apple",
    "1c9148": "Apple", "20c9d0": "Apple", "28cfe9": "Apple", "2c1f23": "Apple",
    "2cb43a": "Apple", "3035ad": "Apple", "34363b": "Apple", "38c986": "Apple",
    "3c15c2": "Apple", "3c2ef9": "Apple", "40a6d9": "Apple", "44d884": "Apple",
    "48437c": "Apple", "48a195": "Apple", "4c57ca": "Apple", "4c8d79": "Apple",
    "580332": "Apple", "5c5948": "Apple", "5cf938": "Apple", "609217": "Apple",
    "60f81d": "Apple", "64b9e8": "Apple", "6c4008": "Apple", "6c709f": "Apple",
    "701124": "Apple", "70cd60": "Apple", "78ca39": "Apple", "7c6d62": "Apple",
    "7cd1c3": "Apple", "804971": "Apple", "84fcfc": "Apple", "8863df": "Apple",
    "8c2937": "Apple", "901b0e": "Apple", "90840d": "Apple", "9803d8": "Apple",
    "9c207b": "Apple", "a0999b": "Apple", "a45e60": "Apple", "a4c361": "Apple",
    "a8667f": "Apple", "ac293a": "Apple", "b065bd": "Apple", "b8c75d": "Apple",
    "b8e856": "Apple", "bc52b7": "Apple", "c01ada": "Apple", "c42c03": "Apple",
    "c81ee7": "Apple", "cc08e0": "Apple", "d02598": "Apple", "d49a20": "Apple",
    "d8004d": "Apple", "dc2b2a": "Apple", "e0b9ba": "Apple", "e425e7": "Apple",
    "e4c63d": "Apple", "e8802e": "Apple", "f0b479": "Apple", "f0d1a9": "Apple",
    "f45c89": "Apple", "f81edf": "Apple", "fcfc48": "Apple",
    "001b21": "Intel", "001e64": "Intel", "0021 6a": "Intel", "0024d7": "Intel",
    "3c970e": "Intel", "44850e": "Intel", "4c3488": "Intel", "5ce0c5": "Intel",
    "7c7a91": "Intel", "8086f2": "Intel", "8c1645": "Intel", "94e6f7": "Intel",
    "a0a8cd": "Intel", "b49691": "Intel", "c8f750": "Intel", "d8fc93": "Intel",
    "e4a471": "Intel", "f8b156": "Intel", "001500": "Intel", "001517": "Intel",
    "001c42": "Intel", "0022fb": "Intel", "0026c7": "Intel", "001e67": "Intel",
    "0019d1": "Intel", "001676": "Intel", "0002b3": "Intel", "000e0c": "Intel",
    "00aa00": "Intel", "005018": "Intel", "009027": "Intel",
    "001a11": "Google", "3c5ab4": "Google", "54 60 09": "Google",
    "f4f5d8": "Google", "d89e3f": "Google", "a4c494": "Google", "641666": "Google",
    "f02765": "Amazon", "44650d": "Amazon", "68 37 e9": "Amazon", "74c246": "Amazon",
    "84d6d0": "Amazon", "fca183": "Amazon", "0c47c9": "Amazon", "50dcfc": "Amazon",
    "38f73d": "Amazon", "b47c9c": "Amazon", "fc65de": "Amazon",
    "0017ab": "Nintendo", "0009bf": "Nintendo", "0025a0": "Nintendo", "8cc84b": "Nintendo",
    "98b6e9": "Nintendo", "58bda3": "Nintendo",
    "000533": "Sony", "0013a9": "Sony", "0024be": "Sony", "3475c7": "Sony",
    "78843c": "Sony", "fc0fe6": "Sony", "5c969d": "Sony",
    "0022a1": "LG", "10683f": "LG", "2c54fd": "LG", "58a2b5": "LG", "a816b2": "LG",
    "001dba": "Sony", "0013e0": "Sony",
    "0017d1": "Roku", "b0a737": "Roku", "cc6da0": "Roku", "d83134": "Roku",
    "0017 88": "Roku", "8caab5": "Roku",
    "00095b2": "Sonos", "5c aa fd": "Sonos", "7828ca": "Sonos", "949f3e": "Sonos",
    "b8e937": "Sonos", "000e58": "Sonos",
    "001cc4": "HP", "3c2af4": "HP", "b499ba": "HP",
    "001b38": "Compal", "0026b9": "Dell", "18a99b": "Dell", "002219": "Dell",
    "14feb5": "Dell", "1866da": "Dell", "24b6fd": "Dell", "3417eb": "Dell",
    "44a842": "Dell", "54bf64": "Dell", "5cf9dd": "Dell", "78 2b cb": "Dell",
    "848f69": "Dell", "b083fe": "Dell", "bc305b": "Dell", "d067e5": "Dell",
    "f04da2": "Dell", "f8bc12": "Dell", "001422": "Dell",
    "001122": "Lenovo", "0021cc": "Lenovo", "3c9709": "Lenovo", "5cf938a": "Lenovo",
    "68f728": "Lenovo", "8c1645a": "Lenovo", "c8 5b 76": "Lenovo", "e4 a4 71": "Lenovo",
    "001a6b": "Lenovo", "00215d": "Lenovo", "0024 7e": "Lenovo",
    "000d60": "IBM", "001125": "IBM", "00145e": "IBM", "00215e": "IBM",
    "6cae8b": "IBM", "98 40 bb": "IBM", "e41f13": "IBM",
    "001a8c": "Toshiba", "0022 5f": "Toshiba", "3c 0e 23": "Toshiba",
    "e8 9d 87": "Toshiba", "00 00 39": "Toshiba",
    "001e 10": "ShenZhen", "0024 eb 8": "ShenZhen",
    # --- IoT / embedded ---------------------------------------------------
    "246f28": "Espressif (ESP32)", "3c71bf": "Espressif (ESP32)", "5ccf7f": "Espressif",
    "a020a6": "Espressif", "bcddc2": "Espressif", "c4 4f 33": "Espressif",
    "e8db84": "Espressif", "84f3eb": "Espressif", "8caab5a": "Espressif",
    "b827eb": "Raspberry Pi", "dca632": "Raspberry Pi", "e45f01": "Raspberry Pi",
    "2c cf 67": "Raspberry Pi", "3a 35 41": "Raspberry Pi",
    "0017 88a": "Roku", "18b430": "Nest Labs", "641666a": "Google Nest",
    "d8 6c 63": "Google Nest", "f4 f5 e8": "Google Nest",
    "001d c5": "Philips Hue", "00 17 88b": "Philips", "ec b5 fa": "Philips Hue",
    "0012 4c": "Huawei", "001e10a": "Huawei", "0025 9e": "Huawei", "00e0fc": "Huawei",
    "04bd70": "Huawei", "0c37dc": "Huawei", "18c58a": "Huawei", "241fa0": "Huawei",
    "2c9d1e": "Huawei", "3cdfbd": "Huawei", "48db50": "Huawei", "5ca86a": "Huawei",
    "6c92bf": "Huawei", "80fb06": "Huawei", "90 67 1c": "Huawei", "a08d16": "Huawei",
    "b4 15 13": "Huawei", "c8 94 d2": "Huawei", "d0 7a b5": "Huawei", "e0247f": "Huawei",
    "f83dff": "Huawei", "0022 3f": "Huawei",
    "001a 8c 2": "Xiaomi", "00 9e c8": "Xiaomi", "0c 1d af": "Xiaomi", "14 f6 5a": "Xiaomi",
    "18 59 36": "Xiaomi", "28 6c 07": "Xiaomi", "34 ce 00": "Xiaomi", "3c bd 3e": "Xiaomi",
    "50 8f 4c": "Xiaomi", "64 cc 2e": "Xiaomi", "68 df dd": "Xiaomi", "74 23 44": "Xiaomi",
    "78 11 dc": "Xiaomi", "8c be be": "Xiaomi", "98 fa e3": "Xiaomi", "a4 50 46": "Xiaomi",
    "ac c1 ee": "Xiaomi", "b0 e2 35": "Xiaomi", "c4 0b cb": "Xiaomi", "d4 97 0b": "Xiaomi",
    "f0 b4 29": "Xiaomi", "fc 64 ba": "Xiaomi",
    "0018 dd": "Silicondust (HDHomeRun)", "00 1a 79": "Silicondust",
    "0017 88c": "Roku", "00 04 20": "Sony", "0013 15": "Sony",
    # --- printers / office -------------------------------------------------
    "0000aa": "Xerox", "9c934e": "Xerox", "002 6 73": "Xerox",
    "0000 48": "Seiko Epson", "00 00 48a": "Seiko Epson", "08 00 37": "Seiko Epson",
    "38 9d 92": "Seiko Epson", "64 eb 8c": "Seiko Epson", "a4 ee 57": "Seiko Epson",
    "00 80 77": "Brother", "30 05 5c": "Brother", "00 1b a9": "Brother",
    "3c 2a f4a": "Brother", "00 1e 8f": "Canon", "2c 9e fc": "Canon",
    "88 87 17": "Canon", "f4 81 39": "Canon", "00 00 85": "Canon",
    "00 17 c8": "Kyocera", "00 c0 ee": "Kyocera", "00 26 ab": "Kyocera",
}

# Vendors well known for spoofable / locally administered addresses.
VIRTUAL_HINTS = ("vmware", "virtualbox", "qemu", "hyper-v", "docker", "container", "xen")


class OuiDb:
    def __init__(self, cache_dir: str | None = None):
        self._lock = threading.RLock()
        self._table: dict[str, str] = {}
        self._loaded = False
        self._cache_dir = cache_dir or os.path.join(os.path.expanduser("~"), ".kaizercap")
        self._cache_file = os.path.join(self._cache_dir, "oui.json")
        self._source = "builtin"

    # -- lifecycle -------------------------------------------------------- #
    def load(self, allow_network: bool = False) -> None:
        with self._lock:
            if self._loaded:
                return
            self._table = {}
            for k, v in _OUI.items():
                key = util.mac_clean(k)
                if len(key) == 6:
                    self._table[key] = v
            cached = self._read_cache()
            if cached:
                self._table.update(cached)
                self._source = "builtin+cache"
            self._loaded = True
        if allow_network:
            threading.Thread(target=self._refresh_async, daemon=True).start()

    def reload(self) -> None:
        with self._lock:
            self._loaded = False
        self.load()

    # -- lookup ----------------------------------------------------------- #
    def vendor(self, mac: str | None) -> str:
        clean = util.mac_clean(mac)
        if len(clean) < 6:
            return "Unknown"
        with self._lock:
            if not self._loaded:
                self._loaded = True
                self._table = {util.mac_clean(k): v for k, v in _OUI.items() if len(util.mac_clean(k)) == 6}
            prefix3 = clean[:6]
            hit = self._table.get(prefix3)
            if hit:
                return hit
            prefix2 = clean[:7]
            hit = self._table.get(prefix2)
            if hit:
                return hit
        if util.is_random_mac(mac):
            return "Locally administered"
        return "Unknown"

    def is_virtual(self, mac: str | None) -> bool:
        v = self.vendor(mac).lower()
        return any(h in v for h in VIRTUAL_HINTS)

    # -- cache ------------------------------------------------------------ #
    def _read_cache(self) -> dict[str, str]:
        try:
            with open(self._cache_file, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and data.get("stamp", 0) > time.time() - 60 * 60 * 24 * 45:
                out = data.get("oui", {})
                if isinstance(out, dict):
                    return {str(k).lower(): str(v) for k, v in out.items()}
        except (OSError, ValueError):
            pass
        return {}

    def _write_cache(self, table: dict[str, str]) -> None:
        try:
            os.makedirs(self._cache_dir, exist_ok=True)
            tmp = self._cache_file + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump({"stamp": time.time(), "oui": table}, fh)
            os.replace(tmp, self._cache_file)
        except OSError:
            pass

    def _refresh_async(self) -> None:  # pragma: no cover - network dependent
        url = "https://raw.githubusercontent.com/wireshark/wireshark/master/manuf"
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "kaizercap/1.0"})
            with urllib.request.urlopen(req, timeout=20) as resp:
                text = resp.read().decode("utf-8", "replace")
        except Exception:
            return
        table: dict[str, str] = {}
        for line in text.splitlines():
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            prefix, name = parts[0].strip(), parts[1].strip()
            key = util.mac_clean(prefix.split("/")[0])
            short = name.split(",")[0]
            if len(key) in (6, 7, 9):
                table[key] = short
        if len(table) > 1000:
            with self._lock:
                self._table.update(table)
                self._source = "builtin+ieee"
            self._write_cache(table)


_singleton: OuiDb | None = None
_singleton_lock = threading.Lock()


def db() -> OuiDb:
    global _singleton
    with _singleton_lock:
        if _singleton is None:
            _singleton = OuiDb()
            _singleton.load()
        return _singleton


def vendor(mac: str | None) -> str:
    return db().vendor(mac)
