"""Drive every view, let it populate, and capture the window.

Run from the repo root:  python tests/view_tour.py
Screenshots land in %TEMP%\\kc-<view>.png
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from kaizercap.gui.app import KaizerCapApp

OUT = os.environ.get("TEMP", ".")
KEYS = ["events", "lan", "web", "capture", "loot", "dns", "recon", "advanced"]


def main() -> int:
    from PIL import ImageGrab

    app = KaizerCapApp()
    app.attributes("-topmost", True)
    app.lift()

    order = list(KEYS)
    errors = []

    def step():
        if not order:
            app.attributes("-topmost", False)
            app.after(300, app.shutdown)
            return
        key = order.pop(0)
        try:
            app.show_view(key)
        except Exception as exc:
            errors.append(f"{key}: {exc}")
        app.update_idletasks()
        app.update()

        def snap():
            try:
                app.update_idletasks()
                app.update()
                x = app.winfo_rootx()
                y = app.winfo_rooty()
                w = app.winfo_width()
                h = app.winfo_height()
                im = ImageGrab.grab(bbox=(x, y, x + w, y + h))
                im.save(os.path.join(OUT, f"kc-{key}.png"))
                print("captured", key, im.size)
            except Exception as exc:
                errors.append(f"{key} grab: {exc}")
            app.after(250, step)

        app.after(2800, snap)

    app.after(2500, step)
    app.mainloop()
    for e in errors:
        print("ERROR", e)
    print("tour done", "ok" if not errors else "with errors")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
