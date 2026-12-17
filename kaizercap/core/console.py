"""The omnibar command interpreter.

KaizerCap's UI is the primary interface, but a bettercap-style command bar is
the fastest way to drive it and the easiest surface to script. Every command
here calls the same ``Session`` API the buttons do, so the two can never drift.

The interpreter is deliberately GUI-free: it returns text and an optional
action marker, which keeps it testable headless.
"""

from __future__ import annotations

import json
import os
import shlex
import time
from dataclasses import dataclass, field
from typing import Any

from .. import __version__, util
from . import netinfo


@dataclass
class ConsoleResult:
    ok: bool = True
    lines: list[str] = field(default_factory=list)
    action: str = ""

    @property
    def text(self) -> str:
        return "\n".join(self.lines)


HELP: dict[str, str] = {
    "help": "help [command] - show this list",
    "auto": "auto on|off|status - the autopilot (detect, discover, intercept)",
    "intercept": "intercept on|off|status - start/stop ARP interception",
    "iface": "iface [name] - list interfaces or switch to one",
    "net.probe": "net.probe - ARP-sweep the subnet and resolve names",
    "net.recon": "net.recon on|off|status - passive discovery / capture",
    "net.sniff": "net.sniff on|off|status - capture packets",
    "net.show": "net.show [filter] - print the host table",
    "arp.spoof": "arp.spoof on|off|status|.targets X|.whitelist X|.fullduplex on|off|.ban on|off|.interval N",
    "dns.spoof": "dns.spoof on|off|status|.add HOST IP|.remove HOST|.clear|.mode hijack|race|.all [IP]",
    "http.proxy": "http.proxy on|off|status|.inject JS|.replace FROM|.with TO|.strip on|off",
    "redirect": "redirect URL|off|status - send every device's pages (HTTP + HTTPS) to URL",
    "https": "https on [URL]|off|status|ca|trust|untrust - HTTPS MITM via the local CA",
    "web": "web [count|clear|export PATH] - live HTTP/HTTPS/DNS activity",
    "creds": "creds [clear|export PATH] - harvested credentials",
    "port.scan": "port.scan HOST [PORTS] - TCP connect scan",
    "syn.scan": "syn.scan HOST [PORTS] - SYN scan (needs Npcap)",
    "events.ignore": "events.ignore TAG - mute an event tag",
    "events.include": "events.include TAG - unmute a tag",
    "events.filters.clear": "events.filters.clear - unmute everything",
    "caplets": "caplets [list|load NAME|unload NAME|reload NAME] - manage plugin scripts",
    "set": "set KEY VALUE - adjust a runtime setting",
    "pcap": "pcap start PATH | pcap stop | pcap save PATH",
    "report": "report [PATH] - write a self-contained HTML report",
    "save": "save [PATH] - store rules and settings as JSON",
    "status": "status - one-line summary",
    "uptime": "uptime - how long this session has been up",
    "clear": "clear - clear the event stream",
    "history": "history - recent commands",
}


class Console:
    def __init__(self, session: Any, autopilot: Any | None = None):
        self.session = session
        self.autopilot = autopilot
        self.ignored: set[str] = set()
        self.history: list[str] = []
        self.spoof_whitelist: set[str] = set()
        self.spoof_targets: set[str] = set()
        self.spoof_fullduplex = True
        self.spoof_ban = False

    # ------------------------------------------------------------------ #
    # entry point
    # ------------------------------------------------------------------ #
    def execute(self, line: str) -> ConsoleResult:
        line = (line or "").strip()
        if not line:
            return ConsoleResult()
        self.history.append(line)
        if len(self.history) > 200:
            self.history = self.history[-200:]
        try:
            argv = shlex.split(line, posix=False)
        except ValueError as exc:
            return ConsoleResult(False, [f"error: {exc}"])
        if not argv:
            return ConsoleResult()
        cmd = argv[0].lower()
        handler, sub = self._resolve(cmd)
        if handler is None:
            if cmd in ("help", "?"):
                handler, sub = self._cmd_help, []
            else:
                return ConsoleResult(False, [f"unknown command: {cmd}. Type 'help'."])
        args = (["." + ".".join(sub)] if sub else []) + argv[1:]
        try:
            return handler(args)
        except Exception as exc:
            return ConsoleResult(False, [f"error: {cmd}: {exc}"])

    def _resolve(self, cmd: str):
        """Map 'dns.spoof.add' -> (_cmd_dns_spoof, ['add'])."""
        parts = cmd.split(".")
        for i in range(len(parts), 0, -1):
            name = "_cmd_" + "_".join(parts[:i]).replace("-", "_")
            fn = getattr(self, name, None)
            if fn is not None:
                return fn, parts[i:]
        return None, []

    # ------------------------------------------------------------------ #
    # help / status
    # ------------------------------------------------------------------ #
    def _cmd_help(self, args: list[str]) -> ConsoleResult:
        if args:
            text = HELP.get(args[0].lower())
            return ConsoleResult(True, [text or f"no help for {args[0]}"])
        lines = ["KaizerCap commands", ""]
        for name in sorted(HELP):
            lines.append("  " + HELP[name])
        lines += ["", "Examples:",
                  "  arp.spoof on",
                  "  dns.spoof.all 192.168.1.99",
                  "  dns.spoof.add bank.example 192.168.1.99",
                  "  http.proxy on",
                  "  http.inject alert(document.domain)"]
        return ConsoleResult(True, lines)

    def _cmd_status(self, args: list[str]) -> ConsoleResult:
        snap = self.session.snapshot()
        info = snap.get("iface") or {}
        cap = snap.get("capture") or {}
        lines = [
            f"KaizerCap {__version__}",
            f"interface : {info.get('name') or '-'}  {info.get('ip') or '-'}  "
            f"{info.get('cidr') or '-'}  gw {info.get('gateway') or '-'}",
            f"capture   : {'running' if cap.get('running') else 'stopped'} "
            f"({cap.get('packets', 0)} packets, {cap.get('pps', 0)} pps)",
            f"mitm      : {'active' if snap.get('mitm') else 'off'}",
            f"hosts     : {snap.get('hosts', 0)}",
            f"sites     : {snap.get('sites', 0)}",
            f"creds     : {snap.get('creds', 0)}",
            f"dns hits  : {snap.get('dns_hits', 0)}",
            f"admin     : {util.is_admin()}",
        ]
        if self.autopilot:
            auto = self.autopilot.status()
            lines.append(f"autopilot : {auto['phase']} - {auto['message']}")
        return ConsoleResult(True, lines)

    def _cmd_uptime(self, args: list[str]) -> ConsoleResult:
        up = time.time() - self.session.stats.started
        return ConsoleResult(True, [f"up {util.fmt_duration(up)}"])

    def _cmd_clear(self, args: list[str]) -> ConsoleResult:
        return ConsoleResult(True, [], action="clear")

    def _cmd_history(self, args: list[str]) -> ConsoleResult:
        return ConsoleResult(True, self.history[-40:] or ["(empty)"])

    # ------------------------------------------------------------------ #
    # autopilot / interface
    # ------------------------------------------------------------------ #
    def _cmd_auto(self, args: list[str]) -> ConsoleResult:
        if not self.autopilot:
            return ConsoleResult(False, ["autopilot not available"])
        action = (args[0] if args else "status").lower()
        if action == "on":
            self.autopilot.start()
            return ConsoleResult(True, ["autopilot on"])
        if action == "off":
            self.autopilot.stop(restore=True)
            return ConsoleResult(True, ["autopilot off, ARP caches restored"])
        st = self.autopilot.status()
        return ConsoleResult(True, [
            f"autopilot : {'on' if st['enabled'] else 'off'}",
            f"phase     : {st['phase']}",
            f"message   : {st['message']}",
            f"intercept : {'on' if st['intercept'] else 'off'} "
            f"({'active' if st['mitm'] else 'inactive'})",
        ])

    def _cmd_intercept(self, args: list[str]) -> ConsoleResult:
        action = (args[0] if args else "status").lower()
        if action == "on":
            if not util.is_admin():
                return ConsoleResult(False, ["Administrator required for ARP interception"])
            if self.autopilot:
                self.autopilot.set_intercept(True)
                return ConsoleResult(True, ["interception requested"])
            ok, reason = self.session.start_mitm(None, fullduplex=True)
            return ConsoleResult(ok, [reason])
        if action == "off":
            if self.autopilot:
                self.autopilot.set_intercept(False)
            self.session.stop_mitm(restore=True)
            return ConsoleResult(True, ["interception stopped, caches restored"])
        running = bool(self.session.poisoner and self.session.poisoner.running)
        return ConsoleResult(True, [f"interception: {'active' if running else 'off'}"])

    def _cmd_caplets(self, args: list[str]) -> ConsoleResult:
        mgr = getattr(self.session, "caplets", None)
        if mgr is None:
            return ConsoleResult(False, ["caplet manager not initialised"])
        action = (args[0] if args else "list").lower()
        if action == "list":
            loaded = set(mgr.caplets.keys())
            rows = []
            for name, desc in sorted(mgr.catalog().items()):
                mark = "*" if name in loaded else " "
                rows.append(f"{mark} {name:<22} {desc}")
            return ConsoleResult(True, rows or ["(no caplets found)"])
        if action in ("load", "reload", "unload") and len(args) < 2:
            return ConsoleResult(False, [f"usage: caplets {action} NAME"])
        name = args[1]
        if action == "load":
            return ConsoleResult(mgr.load(name), [f"caplet {name} loaded" if mgr.get(name)
                                                  else f"could not load {name}"])
        if action == "unload":
            ok = mgr.unload(name)
            return ConsoleResult(ok, [f"caplet {name} unloaded" if ok else f"{name} was not loaded"])
        if action == "reload":
            ok = mgr.reload(name)
            return ConsoleResult(ok, [f"caplet {name} reloaded" if ok else f"could not reload {name}"])
        return ConsoleResult(False, [f"unknown caplets action: {action}"])

    def _cmd_iface(self, args: list[str]) -> ConsoleResult:
        if not args:
            lines = []
            current = self.session.info.key if self.session.info else ""
            for i in netinfo.list_ifaces(include_down=False):
                mark = "*" if i.key == current else " "
                lines.append(f"{mark} {i.name:<28} {i.ip or '-':<16} "
                             f"{i.cidr or '-':<18} gw {i.gateway or '-'}")
            return ConsoleResult(True, lines or ["no interfaces"])
        needle = " ".join(args).lower()
        target = None
        for i in netinfo.list_ifaces(include_down=True):
            if needle in (i.key.lower(), i.name.lower(), i.description.lower()) or needle in i.name.lower():
                target = i
                break
        if not target:
            return ConsoleResult(False, [f"interface not found: {needle}"])
        was_running = bool(self.session.capture and self.session.capture.running)
        self.session.set_iface_pref(target.key)
        info = self.session.autodetect(target.key)
        if info and was_running:
            self.session.start_capture()
        return ConsoleResult(bool(info), [f"using {info.summary()}" if info else "detection failed"])

    # ------------------------------------------------------------------ #
    # discovery / capture
    # ------------------------------------------------------------------ #
    def _cmd_net_probe(self, args: list[str]) -> ConsoleResult:
        self.session.scan_hosts(resolve=True)
        return ConsoleResult(True, ["ARP sweep started"])

    def _cmd_net_recon(self, args: list[str]) -> ConsoleResult:
        action = (args[0] if args else "status").lower()
        if action == "on":
            ok = self.session.start_capture()
            return ConsoleResult(ok, ["passive recon on" if ok else "capture failed to start"])
        if action == "off":
            self.session.stop_capture()
            return ConsoleResult(True, ["passive recon off"])
        running = bool(self.session.capture and self.session.capture.running)
        return ConsoleResult(True, [f"net.recon: {'running' if running else 'stopped'}"])

    def _cmd_net_sniff(self, args: list[str]) -> ConsoleResult:
        return self._cmd_net_recon(args)

    def _cmd_net_show(self, args: list[str]) -> ConsoleResult:
        needle = " ".join(args).lower()
        rows = [h.to_dict() for h in self.session.table.all()]
        if needle:
            rows = [r for r in rows
                    if needle in f"{r['ip']} {r['mac']} {r['vendor']} {r['hostname']}".lower()]
        if not rows:
            return ConsoleResult(True, ["(no hosts)"])
        lines = [f"{'IP':<16}{'MAC':<19}{'HOST':<26}{'VENDOR':<26}{'PORTS'}"]
        for r in rows:
            ports = ",".join(str(p) for p in (r.get("open_ports") or [])[:8]) or "-"
            lines.append(f"{r['ip']:<16}{(r['mac'] or '-'):<19}"
                         f"{(r.get('hostname') or '-'):<26}{(r.get('vendor') or '-')[:24]:<26}{ports}")
        lines.append(f"\n{len(rows)} host(s)")
        return ConsoleResult(True, lines)

    # ------------------------------------------------------------------ #
    # arp.spoof
    # ------------------------------------------------------------------ #
    def _cmd_arp_spoof(self, args: list[str]) -> ConsoleResult:
        p = self.session.poisoner
        action = (args[0] if args else "status").lower()
        if action in (".targets", ".target"):
            if len(args) > 1:
                value = " ".join(args[1:])
                if value in ("", "all", "*"):
                    self.spoof_targets = set()
                else:
                    self.spoof_targets = {x.strip() for x in value.split(",") if x.strip()}
            return ConsoleResult(True, [f"arp.spoof.targets = {','.join(sorted(self.spoof_targets)) or 'all'}"])
        if action == ".whitelist":
            if len(args) > 1:
                self.spoof_whitelist = {x.strip() for x in " ".join(args[1:]).split(",") if x.strip()}
            return ConsoleResult(True, [f"arp.spoof.whitelist = {','.join(sorted(self.spoof_whitelist)) or '(empty)'}"])
        if action == ".fullduplex":
            self.spoof_fullduplex = (args[1].lower() in ("on", "true", "1")) if len(args) > 1 else not self.spoof_fullduplex
            if p:
                p.fullduplex = self.spoof_fullduplex
            return ConsoleResult(True, [f"arp.spoof.fullduplex = {self.spoof_fullduplex}"])
        if action == ".ban":
            self.spoof_ban = (args[1].lower() in ("on", "true", "1")) if len(args) > 1 else not self.spoof_ban
            if p:
                p.ban = self.spoof_ban
                if self.session.forwarder:
                    self.session.forwarder.enabled = not self.spoof_ban
            return ConsoleResult(True, [f"arp.spoof.ban = {self.spoof_ban}"])
        if action == ".interval":
            try:
                if p:
                    p.interval = max(0.3, float(args[1]))
            except (IndexError, ValueError):
                return ConsoleResult(False, ["usage: arp.spoof.interval 1.2"])
            return ConsoleResult(True, [f"arp.spoof.interval = {p.interval if p else '-'}"])
        if action == "on":
            targets = self._resolve_targets()
            ok, reason = self.session.start_mitm(
                targets or None,
                fullduplex=self.spoof_fullduplex,
                ban=self.spoof_ban,
            )
            return ConsoleResult(ok, [reason])
        if action == "off":
            self.session.stop_mitm(restore=True)
            return ConsoleResult(True, ["arp.spoof off, ARP caches restored"])
        if p and p.running:
            return ConsoleResult(True, [f"arp.spoof: running, {len(p.targets)} target(s), "
                                        f"mode {'ban' if p.ban else ('full-duplex' if p.fullduplex else 'one-way')}"])
        return ConsoleResult(True, ["arp.spoof: off"])

    def _resolve_targets(self) -> list[str]:
        if self.spoof_targets:
            ips = list(self.spoof_targets)
        else:
            ips = [h.ip for h in self.session.table.all()
                   if h.mac and not h.is_self and not h.is_gateway]
        if self.spoof_whitelist:
            ips = [ip for ip in ips if ip not in self.spoof_whitelist]
        return ips

    # ------------------------------------------------------------------ #
    # dns.spoof
    # ------------------------------------------------------------------ #
    def _dns(self):
        return self.session.forwarder.dns if self.session.forwarder else None

    def _cmd_dns_spoof(self, args: list[str]) -> ConsoleResult:
        dns = self._dns()
        if dns is None:
            return ConsoleResult(False, ["no interface configured"])
        action = (args[0] if args else "status").lower()
        if action == "on":
            dns.enabled = True
            self.session.bus.emit("rule", {"dns": dns.snapshot()})
            return ConsoleResult(True, [f"dns.spoof on ({len(dns.snapshot())} rule(s), mode {dns.mode})"])
        if action == "off":
            dns.enabled = False
            self.session.bus.emit("rule", {"dns": dns.snapshot()})
            return ConsoleResult(True, ["dns.spoof off"])
        if action == ".add":
            if len(args) < 3:
                return ConsoleResult(False, ["usage: dns.spoof.add HOST IP"])
            ok = self.session.add_dns_rule(args[1], args[2])
            dns.enabled = True
            return ConsoleResult(ok, [f"{args[1]} -> {args[2]}" if ok else "invalid domain or IP"])
        if action == ".remove":
            if len(args) < 2:
                return ConsoleResult(False, ["usage: dns.spoof.remove HOST"])
            self.session.remove_dns_rule(args[1])
            return ConsoleResult(True, [f"removed {args[1]}"])
        if action == ".clear":
            self.session.clear_dns_rules()
            return ConsoleResult(True, ["dns rules cleared"])
        if action == ".mode":
            mode = args[1].lower() if len(args) > 1 else "hijack"
            if mode not in ("hijack", "race"):
                return ConsoleResult(False, ["mode is hijack or race"])
            dns.mode = mode
            return ConsoleResult(True, [f"dns.spoof.mode = {mode}"])
        if action in (".all", "all"):
            ip = args[1] if len(args) > 1 else (self.session.info.ip if self.session.info else "")
            if not util.is_valid_ipv4(ip):
                return ConsoleResult(False, ["usage: dns.spoof.all [IP]"])
            ok = self.session.add_dns_rule("*", ip)
            dns.enabled = True
            return ConsoleResult(ok, [f"every DNS lookup -> {ip}" if ok else "could not add wildcard"])
        if action == ".domains":
            if len(args) > 1:
                for item in " ".join(args[1:]).split(","):
                    if not item.strip():
                        continue
                    host, _, ip = item.partition("=")
                    if util.is_valid_ipv4(ip):
                        self.session.add_dns_rule(host, ip)
            rules = dns.snapshot()
            return ConsoleResult(True, [f"{k} -> {v}" for k, v in rules.items()] or ["(no rules)"])
        rules = dns.snapshot()
        return ConsoleResult(True, [
            f"dns.spoof: {'on' if dns.enabled else 'off'}, mode {dns.mode}, {len(rules)} rule(s)",
            *[f"  {k} -> {v}" for k, v in rules.items()],
        ])

    # ------------------------------------------------------------------ #
    # http.proxy
    # ------------------------------------------------------------------ #
    def _http(self):
        return self.session.forwarder.http if self.session.forwarder else None

    def _cmd_http_proxy(self, args: list[str]) -> ConsoleResult:
        http = self._http()
        if http is None:
            return ConsoleResult(False, ["no interface configured"])
        action = (args[0] if args else "status").lower()
        if action == "on":
            http.enabled = True
            self.session.bus.emit("rule", {"http": {"enabled": True}})
            return ConsoleResult(True, ["http.proxy on"])
        if action == "off":
            http.enabled = False
            self.session.bus.emit("rule", {"http": {"enabled": False}})
            return ConsoleResult(True, ["http.proxy off"])
        if action == ".inject":
            js = " ".join(args[1:]).strip()
            http.inject_js = js
            http.enabled = bool(js) or http.enabled
            self.session.bus.emit("rule", {"http": {"enabled": http.enabled, "js": js}})
            return ConsoleResult(True, [f"injecting {len(js)} bytes" if js else "injection cleared"])
        if action == ".replace":
            http.replace_text = " ".join(args[1:]).strip()
            return ConsoleResult(True, [f"replace from = {http.replace_text!r}"])
        if action == ".with":
            http.replace_with = " ".join(args[1:]).strip()
            return ConsoleResult(True, [f"replace with = {http.replace_with!r}"])
        if action == ".strip":
            on = len(args) < 2 or args[1].lower() in ("on", "true", "1")
            http.strip_csp = on
            http.strip_hsts = on
            return ConsoleResult(True, [f"strip CSP/HSTS = {on}"])
        return ConsoleResult(True, [
            f"http.proxy: {'on' if http.enabled else 'off'}",
            f"  inject   : {http.inject_js or '(none)'}",
            f"  replace  : {http.replace_text or '(none)'} -> {http.replace_with or ''}",
            f"  strip    : CSP={http.strip_csp} HSTS={http.strip_hsts}",
        ])

    def _cmd_http_inject(self, args: list[str]) -> ConsoleResult:
        return self._cmd_http_proxy([".inject"] + args)

    def _cmd_http_replace(self, args: list[str]) -> ConsoleResult:
        if len(args) < 2:
            return ConsoleResult(False, ["usage: http.replace FROM TO"])
        http = self._http()
        if not http:
            return ConsoleResult(False, ["no interface configured"])
        http.replace_text, http.replace_with = args[0], " ".join(args[1:])
        http.enabled = True
        return ConsoleResult(True, [f"replace {args[0]!r} -> {http.replace_with!r}"])

    # ------------------------------------------------------------------ #
    # redirect / HTTPS MITM
    # ------------------------------------------------------------------ #
    def _cmd_redirect(self, args: list[str]) -> ConsoleResult:
        action = (args[0] if args else "status").lower()
        if action in ("off", "none", "clear", "stop"):
            ok, msg = self.session.set_redirect("")
            return ConsoleResult(ok, [msg])
        if action == "status":
            st = self.session.redirect_status()
            h = st.get("https") or {}
            lines = [
                f"redirect: {'on -> ' + str(st.get('url', '')) if st.get('active') else 'off'}"
                f" ({st.get('hits', 0)} page view(s))",
                f"  https mitm : {'on' if h.get('active') else 'off'}"
                f" · {h.get('hits', 0)} redirected · {h.get('observed', 0)} seen"
                f" · {h.get('passed', 0)} passed",
            ]
            if h.get("last_error"):
                lines.append(f"  last error : {h['last_error']}")
            if h.get("ca_cert"):
                lines.append(f"  ca         : {h['ca_cert']}")
            return ConsoleResult(True, lines)
        ok, msg = self.session.set_redirect(" ".join(args))
        return ConsoleResult(ok, [msg])

    def _cmd_https(self, args: list[str]) -> ConsoleResult:
        action = (args[0] if args else "status").lower()
        if action == "on":
            url = " ".join(args[1:]).strip() or self.session.redirect_url
            ok, msg = self.session.start_https_mitm(url or "")
            return ConsoleResult(ok, [msg])
        if action in ("off", "stop"):
            self.session.stop_https_mitm()
            return ConsoleResult(True, ["https mitm off"])
        if action == "ca":
            ok, path = self.session.ensure_ca()
            if not ok:
                return ConsoleResult(False, [path])
            return ConsoleResult(True, [
                f"CA certificate: {path}",
                "install it as a trusted root on the target device to drop the browser warning",
                "'https trust' trusts it on this Windows user account only",
            ])
        if action in ("trust", "untrust"):
            ok, msg = self.session.trust_ca(action == "trust")
            return ConsoleResult(ok, [msg])
        h = self.session.https_status()
        lines = [
            f"https mitm: {'on' if h.get('active') else 'off'}",
            f"  ports      : https {h.get('https_port') or '-'} · http {h.get('http_port') or '-'}",
            f"  redirected : {h.get('hits', 0)}",
            f"  requests   : {h.get('observed', 0)} seen, {h.get('passed', 0)} passed through",
            f"  errors     : {h.get('errors', 0)}"
            + (f" (last: {h['last_error']})" if h.get("last_error") else ""),
            f"  ca         : {h.get('ca_cert') or '-'}",
        ]
        if h.get("firewall"):
            lines.append(f"  firewall   : {h['firewall']}")
        return ConsoleResult(True, lines)

    # ------------------------------------------------------------------ #
    # web / creds
    # ------------------------------------------------------------------ #
    def _cmd_web(self, args: list[str]) -> ConsoleResult:
        action = (args[0] if args else "list").lower()
        if action == "clear":
            self.session.web.clear()
            return ConsoleResult(True, ["web activity cleared"])
        if action == "count":
            return ConsoleResult(True, [f"{self.session.web.count()} session(s)"])
        if action == "export":
            return self._export_web(args[1] if len(args) > 1 else "")
        rows = self.session.web.snapshot()
        if not rows:
            return ConsoleResult(True, ["(no web activity yet)"])
        lines = [f"{'TIME':<13}{'CLIENT':<16}{'TYPE':<7}{'HOST':<34}TITLE / PATH"]
        for r in rows[:120]:
            lines.append(f"{r['time']:<13}{r['client']:<16}{r['proto']:<7}"
                         f"{(r['host'] or r['server'])[:32]:<34}"
                         f"{(r.get('title') or r.get('path') or '')[:60]}")
        lines.append(f"\n{len(rows)} session(s)")
        return ConsoleResult(True, lines)

    def _export_web(self, path: str) -> ConsoleResult:
        import csv
        if not path:
            path = os.path.join(os.getcwd(), "kaizercap-web.csv")
        try:
            os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
            with open(path, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["time", "client", "type", "host", "path", "url", "title",
                            "status", "hits", "bytes"])
                for r in self.session.web.snapshot():
                    w.writerow([r["time"], r["client"], r["proto"], r["host"], r["path"],
                                r["url"], r["title"], r["status"], r["hits"], r["nbytes"]])
            return ConsoleResult(True, [f"wrote {path}"])
        except Exception as exc:
            return ConsoleResult(False, [f"export failed: {exc}"])

    def _cmd_creds(self, args: list[str]) -> ConsoleResult:
        action = (args[0] if args else "list").lower()
        if action == "clear":
            self.session.harvester.clear()
            return ConsoleResult(True, ["credentials cleared"])
        if action == "export":
            path = args[1] if len(args) > 1 else os.path.join(os.getcwd(), "kaizercap-credentials.txt")
            try:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(self.session.harvester.export_text())
                return ConsoleResult(True, [f"wrote {path}"])
            except Exception as exc:
                return ConsoleResult(False, [f"export failed: {exc}"])
        creds = self.session.harvester.all()
        if not creds:
            return ConsoleResult(True, ["(no credentials yet)"])
        return ConsoleResult(True, [
            f"{c.proto:<12} {c.src:<15} -> {c.dst:<15} "
            f"{('/'.join(x for x in (c.username, c.password) if x) or c.extra)}"
            for c in creds[-100:]
        ])

    # ------------------------------------------------------------------ #
    # scanning
    # ------------------------------------------------------------------ #
    def _cmd_port_scan(self, args: list[str]) -> ConsoleResult:
        if not args:
            return ConsoleResult(False, ["usage: port.scan HOST [PORTS]"])
        host = args[0]
        ports = args[1] if len(args) > 1 else "top100"
        if not util.is_valid_ipv4(host):
            return ConsoleResult(False, ["host must be an IPv4 address"])
        self.session.scan_ports(host, ports)
        return ConsoleResult(True, [f"connect scan on {host} ({ports})"])

    def _cmd_syn_scan(self, args: list[str]) -> ConsoleResult:
        if args and args[0].lower() == "stop":
            return ConsoleResult(False, ["SYN scan stop is not supported in this build"])
        if not args:
            return ConsoleResult(False, ["usage: syn.scan HOST [PORTS]"])
        host = args[0]
        ports = args[1] if len(args) > 1 else "top100"
        self.session.syn_scan_host(host, ports)
        return ConsoleResult(True, [f"SYN scan on {host} ({ports})"])

    # ------------------------------------------------------------------ #
    # events / settings / files
    # ------------------------------------------------------------------ #
    def _cmd_events_ignore(self, args: list[str]) -> ConsoleResult:
        if not args:
            return ConsoleResult(False, ["usage: events.ignore TAG"])
        self.ignored.add(args[0].lower())
        return ConsoleResult(True, [f"muted {args[0]}"], action="mute")

    def _cmd_events_include(self, args: list[str]) -> ConsoleResult:
        if not args:
            return ConsoleResult(False, ["usage: events.include TAG"])
        self.ignored.discard(args[0].lower())
        return ConsoleResult(True, [f"unmuted {args[0]}"], action="unmute")

    def _cmd_events_filters_clear(self, args: list[str]) -> ConsoleResult:
        self.ignored.clear()
        return ConsoleResult(True, ["all event tags unmuted"], action="unmute")

    def _cmd_set(self, args: list[str]) -> ConsoleResult:
        if len(args) < 2:
            return ConsoleResult(False, ["usage: set KEY VALUE"])
        key = args[0].lower()
        value = " ".join(args[1:])
        if key in ("sample_pps", "sample"):
            self.session.sample_pps = max(1, int(value))
            return ConsoleResult(True, [f"sample_pps = {self.session.sample_pps}"])
        if key in ("max_packets", "packets"):
            self.session.max_packets = max(100, int(value))
            return ConsoleResult(True, [f"max_packets = {self.session.max_packets}"])
        if key == "dissect":
            self.session.dissect_enabled = value.lower() in ("on", "true", "1", "yes")
            return ConsoleResult(True, [f"dissect = {self.session.dissect_enabled}"])
        if key in ("auto.discover", "discover_every"):
            if self.autopilot:
                self.autopilot.discover_every = max(10.0, float(value))
            return ConsoleResult(True, [f"discover_every = {value}"])
        if key in ("arp.interval", "poison.interval"):
            if self.session.poisoner:
                self.session.poisoner.interval = max(0.3, float(value))
            return ConsoleResult(True, [f"arp interval = {value}"])
        if key == "dns.mode":
            if self.session.forwarder:
                self.session.forwarder.dns.mode = value
            return ConsoleResult(True, [f"dns mode = {value}"])
        return ConsoleResult(False, [f"unknown setting: {key}"])

    def _cmd_pcap(self, args: list[str]) -> ConsoleResult:
        action = (args[0] if args else "status").lower()
        if action == "start":
            if len(args) < 2:
                return ConsoleResult(False, ["usage: pcap start PATH"])
            ok, msg = self.session.start_pcap(args[1])
            return ConsoleResult(ok, [f"writing {msg}" if ok else msg])
        if action == "stop":
            path = self.session.stop_pcap()
            return ConsoleResult(True, [f"closed {path}" if path else "no pcap writer"])
        if action == "save":
            path = args[1] if len(args) > 1 else os.path.join(os.getcwd(), "kaizercap-capture.pcap")
            ok, msg = self.session.export_pcap(path)
            return ConsoleResult(ok, [f"wrote {msg}" if ok else msg])
        cap = self.session.capture
        return ConsoleResult(True, [f"pcap writer: {cap._pcap_path if cap and cap._pcap_path else 'off'}"])

    def _cmd_report(self, args: list[str]) -> ConsoleResult:
        path = args[0] if args else os.path.join(os.getcwd(), "kaizercap-report.html")
        ok, msg = self.session.export_report(path)
        return ConsoleResult(ok, [f"wrote {msg}" if ok else msg])

    def _cmd_save(self, args: list[str]) -> ConsoleResult:
        path = args[0] if args else os.path.join(
            os.environ.get("APPDATA", os.path.expanduser("~")), "KaizerCap", "session.json")
        data = {
            "version": __version__,
            "saved": util.fmt_dt(),
            "dns": {
                "enabled": self.session.forwarder.dns.enabled if self.session.forwarder else False,
                "mode": self.session.forwarder.dns.mode if self.session.forwarder else "hijack",
                "rules": self.session.forwarder.dns.snapshot() if self.session.forwarder else {},
            },
            "http": {
                "enabled": self.session.forwarder.http.enabled if self.session.forwarder else False,
                "inject_js": self.session.forwarder.http.inject_js if self.session.forwarder else "",
                "replace_text": self.session.forwarder.http.replace_text if self.session.forwarder else "",
                "replace_with": self.session.forwarder.http.replace_with if self.session.forwarder else "",
            },
            "arp": {
                "targets": sorted(self.spoof_targets),
                "whitelist": sorted(self.spoof_whitelist),
                "fullduplex": self.spoof_fullduplex,
                "ban": self.spoof_ban,
            },
            "events": {"ignored": sorted(self.ignored)},
        }
        try:
            os.makedirs(os.path.dirname(os.path.abspath(path)) or ".", exist_ok=True)
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
            return ConsoleResult(True, [f"saved {path}"])
        except Exception as exc:
            return ConsoleResult(False, [f"save failed: {exc}"])
