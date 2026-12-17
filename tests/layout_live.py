import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from kaizercap.gui.app import KaizerCapApp

out = []


def report(widget, label, depth=0):
    try:
        out.append("  " * depth + f"{label} [{widget.winfo_class()}] "
                   f"mapped={widget.winfo_ismapped()} "
                   f"x={widget.winfo_x()} y={widget.winfo_y()} "
                   f"w={widget.winfo_width()} h={widget.winfo_height()} "
                   f"req={widget.winfo_reqwidth()}x{widget.winfo_reqheight()}")
    except Exception as exc:
        out.append("  " * depth + f"{label} err={exc}")


def main():
    app = KaizerCapApp()

    def dump():
        out.append(f"window {app.winfo_width()}x{app.winfo_height()}")
        nav = app._nav_buttons["events"].master.master
        out.append("nav children:")
        for s in nav.pack_slaves():
            report(s, s.winfo_name(), 1)
            if s is not app._nav_buttons["events"].master:
                for c in s.pack_slaves():
                    report(c, c.winfo_name(), 2)
        out.append("events header:")
        report(app.views["events"].header_actions, "actions", 1)
        for c in app.views["events"].header_actions.pack_slaves():
            report(c, c.winfo_name(), 2)
        with open(os.path.join(os.path.dirname(__file__), "layout_dump.txt"),
                  "w", encoding="utf-8") as fh:
            fh.write("\n".join(out))
        app.shutdown()

    app.after(2500, dump)
    app.mainloop()
    print("\n".join(out[-40:]))


if __name__ == "__main__":
    main()
