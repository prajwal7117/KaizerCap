import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from kaizercap.gui.app import KaizerCapApp


def main() -> int:
    app = KaizerCapApp()
    out = []

    def report(tag):
        web = app.session.web
        view = app.views["web"]
        out.append(f"{tag}: t={time.time()-t0:.1f} sessions={web.count()} "
                   f"snapshot={len(web.snapshot())} rows={len(view._rows)} "
                   f"tree={len(view.table.ids())} current={app._current} "
                   f"capturing={bool(app.session.capture and app.session.capture.running)}")

    t0 = time.time()
    app.after(4000, lambda: (app.show_view("web"), report("shown")))
    app.after(6500, lambda: report("3.5s later"))
    app.after(9000, lambda: report("6s later"))
    app.after(9500, app.shutdown)
    app.mainloop()
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
