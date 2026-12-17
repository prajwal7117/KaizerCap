import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from kaizercap.gui.app import KaizerCapApp


def dump(widget, label, depth=0):
    info = []
    try:
        info.append(f"mapped={widget.winfo_ismapped()}")
        info.append(f"x={widget.winfo_x()} y={widget.winfo_y()}")
        info.append(f"w={widget.winfo_width()} h={widget.winfo_height()}")
        info.append(f"req={widget.winfo_reqwidth()}x{widget.winfo_reqheight()}")
    except Exception as exc:
        info.append(f"err={exc}")
    print("  " * depth + f"{label} [{widget.winfo_class()}] " + " ".join(info))
    for child in widget.winfo_children()[:14]:
        dump(child, child.winfo_name(), depth + 1)


def main():
    app = KaizerCapApp()
    app.update_idletasks()
    app._reveal()
    app.update()
    print("window", app.winfo_width(), app.winfo_height())
    print("head children:")
    ev = app.views["events"]
    head = ev.header_actions.master
    for s in head.pack_slaves():
        dump(s, s.winfo_name())
    print("header actions:")
    dump(ev.header_actions, "header_actions")
    app.shutdown()


if __name__ == "__main__":
    main()
