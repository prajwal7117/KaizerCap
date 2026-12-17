# KaizerCap

**By Prajwal Yadav**

Windows-first network workbench: automatic discovery, live capture, ARP
interception, DNS control, credential capture, and a single-URL redirect for
every connected device — all in one native desktop app.

KaizerCap is not a wrapper around a web UI. Every view is drawn with Tk/ttk,
and the whole capture → forward → observe pipeline runs inside the process.

> [!TIP]
> **Anyone can run it — no coding needed.** Install **Python 3.10+** from
> <https://www.python.org/downloads/> (tick **Add python.exe to PATH**), then
> double-click **`KaizerCap.cmd`** and accept the UAC prompt. The launcher
> automatically installs the required Python packages and, if **Npcap** (the
> free packet capture driver) is missing, offers to download and install it
> from <https://npcap.com> for you.
>
> Manual options: `KaizerCap.cmd --install-npcap` · `python run.py --install-npcap`
> · in the GUI: **Advanced → Diagnostics → Install Npcap**.

**Related project:** [KaizerScan](https://github.com/prajwal7117/KaizerScan) — autonomous web/API vulnerability scanner with GUI, CLI and reports.

---

## Install requirements (new PC / showcase laptop)

1. Install **Python 3.10+** from <https://www.python.org/downloads/> and tick
   **Add python.exe to PATH**.
2. Install the pip packages:

```bat
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

That is all you need to install by hand — `KaizerCap.cmd` runs
`pip install -r requirements.txt` automatically when packages are missing and
offers to download **Npcap** (the free packet capture driver from
<https://npcap.com>) on first start.

**Can anyone run it?** Yes — on Windows 10/11 with Python 3.10+, double-click
`KaizerCap.cmd` and accept the UAC prompt. The launcher installs the Python
packages and, if Npcap is missing, asks whether to download and silently
install the latest installer from <https://npcap.com/dist/>. You can also skip
the prompt and install/repair Npcap directly:

```bat
KaizerCap.cmd --install-npcap
:: or, without the launcher:
python run.py --install-npcap
```

In the GUI the same option is under **Advanced → Diagnostics → Install
Npcap**. The installer is cached in `tools/downloads/`, so an offline rerun
works; for a completely offline PC download `npcap-*.exe` from npcap.com and
run it once (Administrator). Npcap's default install mode is all KaizerCap and
scapy need; "WinPcap API-compatible mode" is optional. Without Npcap,
KaizerCap still opens in limited / read-only mode.

**Offline / venue setup (no internet at the stall):** download the packages
once on a PC that has internet, copy the `wheels` folder together with the
project, then install from it on the venue laptop:

```bat
:: on a PC with internet
python -m pip download -r requirements.txt -d wheels

:: on the venue laptop
python -m pip install --no-index --find-links wheels -r requirements.txt
```

---

## One-click start (Administrator)

1. Open the **Kaizercap** folder on the Desktop.
2. Double-click **`KaizerCap.cmd`**.
3. Accept the UAC prompt.

The launcher checks for Python and the required packages, installs anything
missing, offers to download and install Npcap when it is missing, and then
starts the app elevated so raw sockets, ARP poisoning and userspace forwarding
work.

If Windows asks for permission again, choose **Yes** — Administrator is what
lets KaizerCap see other devices' traffic and redirect them.

### Requirements

| Component | Notes |
|---|---|
| Windows 10 / 11 | Windows-first build |
| Python 3.10+ | `python` or the `py -3` launcher |
| Npcap | Packet capture driver; free from <https://npcap.com>. Auto-download/install: `KaizerCap.cmd --install-npcap`, `python run.py --install-npcap` or **Advanced → Diagnostics → Install Npcap** |
| Administrator | Required for capture, ARP interception and redirects |
| `scapy`, `Pillow`, `cryptography`, `brotli` | Listed in `requirements.txt`; installed by the launcher (`cryptography` powers HTTPS interception, `brotli` decodes Brotli-compressed HTTP bodies) |

If the app does not appear, check `error.log` next to the launcher. For a
visible console while troubleshooting, run:

```bat
KaizerCap.cmd --no-elevate
```

---

## What happens automatically

On launch KaizerCap:

1. Detects the interface to work on. Physical Ethernet/Wi-Fi is preferred over
   VPN tunnels, WireGuard/Tailscale and hypervisor switches even when the
   tunnel owns the default route — those adapters cannot reach the LAN. Pin a
   different adapter with **Advanced → Session interface**, the `iface`
   console command or `--iface`; the choice is kept while the network changes.
2. Learns the local address, subnet and gateway MAC.
3. Starts passive capture.
4. ARP-sweeps the subnet, resolves hostnames and vendors, and keeps the LAN
   table current from both the sweep and live traffic.
5. Extracts what devices are viewing: cleartext HTTP URLs and page titles,
   HTTPS server names from the TLS handshake, and DNS query names.
6. When running as Administrator, full-duplex interception of all discovered
   devices starts automatically.

If Wi-Fi changes (new network, new subnet, new gateway), KaizerCap notices
within a few seconds, restores the old ARP caches, re-detects the new link and
re-arms capture and interception on it. No restart, no manual IP entry.

---

## Views

| View | Purpose |
|---|---|
| **Events** | Unified log: auto-pilot phases, hosts, DNS, HTTP, credentials, alerts. Filter by kind, mute noise, export. |
| **LAN** | Every device on the subnet: IP, MAC, vendor, hostname, OS guess, open ports, traffic. Multi-select, then intercept selected or all. |
| **Web** | What devices are actually viewing. HTTP URLs and page titles, HTTPS SNI, DNS names. Filter by type, search, or pick one device from the **All devices** dropdown. |
| **Capture** | Live packet table, BPF filter, pause/clear/export, PCAP export. |
| **Loot** | Captured credentials: HTTP Basic/forms, FTP, IMAP/POP/SMTP, and more. |
| **DNS** | Live queries plus spoofing rules. `hijack` answers and drops the real query; `race` answers while forwarding. |
| **Recon** | Port scans (TCP connect and SYN), service/banner hints. |
| **Advanced** | HTTPS interception, HTTP injection/rewriting, forwarding statistics, interface details, diagnostics. |

The navbar badges are live counters: unread events, hosts, web sessions,
packets, credentials, DNS hits, open ports.

---

## Redirect every device to one URL

This is the fastest way to point the whole network at a page you control.

1. Open the **Web** view.
2. Type a URL in **Redirect every connected device to**.
3. Press **Redirect all** (or Enter).

KaizerCap arms the redirect immediately and, when elevated, turns on
interception for every discovered device automatically. The next time a device
opens a page, it receives a `302 Found` to your URL instead.

**HTTPS is redirected too.** Arming the redirect also starts a local TLS proxy
on `:443` (and an HTTP listener on `:80`) and points victims' DNS at it with a
catch-all rule, while the redirect target stays resolvable so its own page
loads. The proxy authenticates with a per-host certificate signed by
KaizerCap's local CA (`%USERPROFILE%\.kaizercap\ca\kaizercap-ca.pem`), so the
browser shows a certificate warning until that CA is installed as a trusted
root on the device — **Advanced → HTTPS interception** has *Open CA folder*,
*Copy CA path* and *Trust CA on this PC* (trusts it for the current Windows
user only; `https trust` / `https untrust` do the same). Requests to the
redirect destination itself are always passed through, so a cached DNS answer
cannot cause a redirect loop, and a catch-all rule you had set yourself is
restored when the redirect is cleared. When running elevated, the launcher's
firewall rule (`KaizerCap MITM`, inbound TCP 80/443) is created or reused so
LAN clients can reach the listeners. Decrypted requests also appear in the Web
view marked `HTTPS`.

Only page navigation is redirected — the target page's CSS, JS, images and API
calls are passed through to the real server, so the page works. Clients using
DNS-over-HTTPS, cached DNS, or HTTP/3 (QUIC) may skip the proxy; QUIC normally
falls back to TCP/443 and is intercepted after all.

From the omnibar: `redirect URL` / `redirect off` / `redirect status`,
`https on [URL]|off|status|ca|trust|untrust`.

Press **Stop** to clear the redirect and stop the HTTPS proxy. Interception and
capture keep running. The redirect survives network changes and re-arms on the
new link.

Typical uses: a captive-portal page, a notice, a lab landing page, or a
phishing-awareness training page.

---

## Interception and forwarding

- Layer-2 forwarding rewrites the destination MAC and retransmits; the kernel
  is never reconfigured and `ip_forward` is not required.
- ARP poisoning is full-duplex by default: devices see us as the gateway, and
  the gateway sees us as each device.
- Stopping interception restores the original ARP mappings.
- DHCP is not spoofed.

---

## Command line

```bat
python -m kaizercap                 :: GUI (elevation handled by the launcher)
python -m kaizercap --no-gui        :: print interface detection and exit
python -m kaizercap --discover      :: ARP-sweep and print found hosts
python -m kaizercap --iface "Wi-Fi" :: force a specific interface (GUI pins it)
python -m kaizercap --version
```

`run.py` is an alternative entry point that self-elevates.

---

## Files

```
Kaizercap/
  KaizerCap.cmd      one-click elevated launcher
  run.py             alternate Python launcher
  requirements.txt
  README.md
  kaizercap/
    core/            capture, forwarding, poison, DNS/HTTP rewrite, web observer
    gui/             Tk shell, widgets, views, theme, icons, branding
  assets/            logo, emblem, wordmark, icon
  tests/             headless probes and GUI smoke tests
  tools/             asset build helpers
```

## Troubleshooting

- **“Npcap not found”** — install Npcap, then restart the app.
- **Capture is on but no hosts** — the network may isolate clients (AP
  isolation). Try the wired side or your own hotspot.
- **Intercept is greyed out** — the app is not elevated, or no gateway MAC was
  resolved yet. Wait for discovery, or use **Elevate**.
- **Redirect does nothing** — the device may be using DNS-over-HTTPS or a
  cached DNS entry. Plain HTTP relies on the hijacked DNS and in-path rewrite;
  HTTPS additionally needs the local CA trusted on the device to avoid the
  browser's certificate warning (and a browser that happily blocks the
  self-signed cert will simply refuse the page).
- **HTTPS proxy unreachable from other devices** — KaizerCap (elevated) adds
  the `KaizerCap MITM` inbound rule for TCP 80/443 on first use; a third-party
  firewall, wrong interface (Advanced → Session interface) or a client VPN on
  the device can still block it. `https status` shows the last error and the
  firewall state.
- **Window looks clipped** — KaizerCap opts into per-monitor DPI awareness; on
  unusual scaling, resize the window once to re-fit the tables.

---

Use KaizerCap only on networks you own or are explicitly authorized to test.

**By Prajwal Yadav**
