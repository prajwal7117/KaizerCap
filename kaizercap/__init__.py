"""KaizerCap - an integrated network capture and MITM workbench.

Public entry points:
    kaizercap.gui.app.main()   - launch the GUI
    kaizercap.core.session     - programmatic session API
"""

__version__ = "1.0.0"
APP_NAME = "KaizerCap"
AUTHOR = "Prajwal Yadav"
APP_TAGLINE = "capture / dissect / poison / own the wire"
APP_CREDIT = f"KaizerCap by {AUTHOR}"

__all__ = [
    "__version__", "APP_NAME", "AUTHOR", "APP_TAGLINE", "APP_CREDIT",
]
