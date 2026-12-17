"""Example KaizerCap caplet: log HTTP page titles to the event stream.

Load it from the omnibar:

    caplets load example_title_logger

A caplet is any Python file in this directory that defines a ``Caplet``
subclass. Override the event hooks you care about; the manager calls them on
the capture thread, so keep handlers fast and never block on user input.
"""

from kaizercap.core.caplets import Caplet


class TitleLogger(Caplet):
    name = "example_title_logger"
    description = "Log every observed HTTP page title"
    author = "Prajwal Yadav"
    version = "1.0"

    def on_http(self, entry):
        title = entry.get("title")
        if title:
            self.bus.log(f"{entry['src']} -> {entry['url']} [{title}]", "info")
