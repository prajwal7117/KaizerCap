# KaizerCap caplets

Drop a `.py` file here that defines one `Caplet` subclass and it becomes
loadable at runtime.

```python
from kaizercap.core.caplets import Caplet

class MyCaplet(Caplet):
    name = "my_caplet"
    description = "what it does"

    def on_host_new(self, host):
        self.bus.log(f"new host {host.ip} {host.mac}", "info")
```

## Loading

From the KaizerCap omnibar (the same command bar the GUI uses):

```
caplets list
caplets load my_caplet
caplets unload my_caplet
caplets reload my_caplet
```

Built-in caplets (`auto_deauth`, `dns_logger`, `http_title_logger`,
`cred_alert`) live in `kaizercap/core/caplets.py` and are loadable the same way.

## Available hooks

`on_load` / `on_unload`, `on_packet(pkt)`, `on_host_new(host)`,
`on_host_update(host)`, `on_dns(entry)`, `on_http(entry)`,
`on_credential(cred)`, `on_mitm_start` / `on_mitm_stop`,
`on_capture_start` / `on_capture_stop`.

Handlers run on the capture thread. Keep them quick; move slow work to your
own thread. `self.session` is the live `Session`, `self.bus` the event bus.
