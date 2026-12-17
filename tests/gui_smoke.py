"""Boot the GUI, let it settle, then close. Used to catch Tk errors on CI."""

import os
import sys
import traceback

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from kaizercap.gui.app import KaizerCapApp


def main() -> int:
    app = KaizerCapApp()
    errors = []

    def close():
        try:
            app.shutdown()
        except Exception:
            traceback.print_exc()
            errors.append("shutdown")

    app.after(3000, close)
    try:
        app.mainloop()
    except Exception:
        traceback.print_exc()
        errors.append("mainloop")
    print("GUI boot:", "ok" if not errors else "failed")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
