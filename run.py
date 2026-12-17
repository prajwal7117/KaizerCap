"""KaizerCap launcher.

Windows needs Administrator for raw sockets, so this script re-launches itself
elevated when it can. Pass --no-elevate to stay in the current integrity level.

    python run.py
    python run.py --no-elevate --iface "Wi-Fi"
"""

from __future__ import annotations

import os
import sys


def _is_admin() -> bool:
    if os.name != "nt":
        try:
            return os.geteuid() == 0
        except AttributeError:
            return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _elevate() -> bool:
    if os.name != "nt" or _is_admin():
        return False
    try:
        import ctypes
        params = " ".join(f'"{a}"' for a in sys.argv)
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
        return int(rc) > 32
    except Exception:
        return False


def main() -> int:
    if "--no-elevate" not in sys.argv and _elevate():
        return 0
    if "--no-elevate" in sys.argv:
        sys.argv.remove("--no-elevate")

    # make the package importable when run from the repo root
    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)

    try:
        from kaizercap.__main__ import main as cli_main
    except ImportError as exc:
        print(f"cannot import kaizercap: {exc}")
        print("run 'pip install -r requirements.txt' first")
        return 1
    return cli_main()


if __name__ == "__main__":
    sys.exit(main())
