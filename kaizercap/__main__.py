"""``python -m kaizercap`` entry point."""

from __future__ import annotations

import argparse
import sys


def _parse() -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="kaizercap", description="KaizerCap network workbench")
    p.add_argument("--iface", help="interface name or device path to use")
    p.add_argument("--no-gui", action="store_true", help="headless: print detection and exit")
    p.add_argument("--discover", action="store_true", help="headless: ARP-sweep the subnet and print hosts")
    p.add_argument("--version", action="store_true")
    return p.parse_args()


def main() -> int:
    from . import __version__, APP_NAME

    args = _parse()
    if args.version:
        print(f"{APP_NAME} {__version__}")
        return 0

    from . import util
    from .core import netinfo

    if args.no_gui or args.discover:
        info = netinfo.detect(args.iface)
        if not info:
            print("no interface detected")
            return 1
        print(f"interface : {info.name}")
        print(f"key       : {info.key}")
        print(f"address   : {info.ip}")
        print(f"mac       : {info.mac}")
        print(f"subnet    : {info.cidr or '-'}")
        print(f"gateway   : {info.gateway or '-'}")
        print(f"gw mac    : {info.gateway_mac or '-'}")
        print(f"wireless  : {info.wireless}")
        print(f"admin     : {util.is_admin()}")
        ok, why = util.npcap_available()
        print(f"capture   : {'ok' if ok else 'missing'} ({why})")
        if args.discover:
            from .core.events import EventBus
            from .core.hosts import HostTable, arp_sweep, resolve_hostnames

            bus = EventBus()
            table = HostTable(bus)
            table.set_local(info.ips, info.gateway, cidr=info.cidr or "")
            arp_sweep(info.key, info.cidr, bus, table)
            resolve_hostnames(table, bus)
            print(f"\n{'ip':<16}{'mac':<18}{'vendor':<28}hostname")
            for h in table.all():
                print(f"{h.ip:<16}{h.mac or '-':<18}{(h.vendor or '-')[:26]:<28}{h.hostname}")
        return 0

    from .gui.app import main as gui_main
    gui_main(args.iface)
    return 0


if __name__ == "__main__":
    sys.exit(main())
