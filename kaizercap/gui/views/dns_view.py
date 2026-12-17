"""DNS: redirect lookups and watch every query on the wire."""

from __future__ import annotations

import tkinter as tk
from typing import Any

from ... import util
from .. import theme
from .. import widgets as w
from .base import View, apply_filter, dim


MODES = [("hijack", "Hijack"), ("race", "Race")]


class DnsView(View):
    key = "dns"
    nav_label = "DNS"
    nav_icon = "globe"
    title = "DNS control"
    subtitle = ("Answer lookups yourself instead of racing the real resolver. "
                "Hijack drops the query and replies; race forwards it and replies too.")

    def build(self) -> None:
        self._rules: dict[str, str] = {}
        self._hits: dict[str, int] = {}
        self._query_filter = ""
        self._seq = 0
        self._seen: dict[str, float] = {}

        self.add_action("Refresh", self.refresh_rules, icon="refresh")
        self.add_action("Clear log", self._clear_log, icon="trash")

        bar = self.toolbar()
        tk.Label(bar, text="MODE", bg=theme.BG, fg=theme.MUTED,
                 font=("Segoe UI Semibold", 7)).pack(side="left", padx=(0, 6))
        self.mode_seg = w.Segmented(bar, MODES, self._set_mode, bg=theme.BG)
        self.mode_seg.pack(side="left")
        tk.Label(bar, text="SPOOFING", bg=theme.BG, fg=theme.MUTED,
                 font=("Segoe UI Semibold", 7)).pack(side="left", padx=(16, 6))
        self.enable_var = tk.BooleanVar(value=True)
        self.enable_switch = w.Switch(bar, self.enable_var, self._set_enabled,
                                      bg=theme.BG)
        self.enable_switch.pack(side="left")
        self.state_label = dim(bar, "waiting for an interface")
        self.state_label.pack(side="left", padx=(10, 0))
        self.count_label = dim(bar, "0 queries")
        self.count_label.pack(side="right")

        split = tk.PanedWindow(self.body, orient="horizontal", bg=theme.BG,
                               sashwidth=6, sashrelief="flat", bd=0)
        split.pack(fill="both", expand=True)

        left = tk.Frame(split, bg=theme.BG)
        split.add(left, stretch="never", minsize=360, width=430)
        self._build_rules(left)

        right = tk.Frame(split, bg=theme.BG)
        split.add(right, stretch="always", minsize=520, width=900)
        self._build_queries(right)

    # -- rules panel -------------------------------------------------------- #
    def _build_rules(self, parent: tk.Misc) -> None:
        card = w.Card(parent, "Spoofing rules", "domain or *.domain -> answer",
                      pad=12)
        card.pack(fill="both", expand=True)

        row = tk.Frame(card.body, bg=theme.PANEL)
        row.pack(fill="x", pady=(0, 6))
        self.host_var = tk.StringVar()
        self.ip_var = tk.StringVar(value=self._default_ip())
        host_entry = tk.Entry(row, textvariable=self.host_var, bg=theme.INPUT,
                              fg=theme.TEXT, insertbackground=theme.GREEN,
                              relief="flat", bd=0, highlightthickness=1,
                              highlightbackground=theme.BORDER_SOFT,
                              highlightcolor=theme.GREEN, font=theme.FONT_UI_SM)
        host_entry.pack(side="left", fill="x", expand=True, ipady=4)
        tk.Label(row, text="->", bg=theme.PANEL, fg=theme.MUTED).pack(side="left",
                                                                      padx=5)
        ip_entry = tk.Entry(row, textvariable=self.ip_var, bg=theme.INPUT,
                            fg=theme.TEXT, insertbackground=theme.GREEN,
                            relief="flat", bd=0, highlightthickness=1,
                            highlightbackground=theme.BORDER_SOFT,
                            highlightcolor=theme.GREEN, font=theme.FONT_UI_SM,
                            width=15)
        ip_entry.pack(side="left", ipady=4)
        host_entry.bind("<Return>", lambda e: self._add_rule())
        ip_entry.bind("<Return>", lambda e: self._add_rule())
        w.Button(row, "Add", self._add_rule, kind="accent", bg=theme.PANEL,
                 padx=8, pady=4).pack(side="left", padx=(6, 0))

        quick = tk.Frame(card.body, bg=theme.PANEL)
        quick.pack(fill="x", pady=(0, 6))
        w.Button(quick, "Wildcard: all lookups -> this host", self._wildcard,
                 kind="ghost", bg=theme.PANEL, padx=6, pady=3,
                 font=theme.FONT_UI_XS).pack(side="left")
        w.Button(quick, "Remove wildcard", self._remove_wildcard, kind="ghost",
                 bg=theme.PANEL, padx=6, pady=3,
                 font=theme.FONT_UI_XS).pack(side="left", padx=(4, 0))

        self.rules_table = w.DataTable(
            card.body,
            columns=[("host", "Domain", 190), ("answer", "Answer", 110),
                     ("hits", "Hits", 56)],
            height=9,
            context_provider=self._rule_context,
            empty_text="no rules - add one above",
        )
        self.rules_table.pack(fill="both", expand=True)

        foot = tk.Frame(card.body, bg=theme.PANEL)
        foot.pack(fill="x", pady=(8, 0))
        w.Button(foot, "Remove selected", self._remove_selected, kind="ghost",
                 bg=theme.PANEL, padx=7, pady=3).pack(side="left")
        w.Button(foot, "Clear all", self._clear_rules, kind="danger",
                 bg=theme.PANEL, padx=7, pady=3).pack(side="left", padx=(5, 0))

    # -- query log ---------------------------------------------------------- #
    def _build_queries(self, parent: tk.Misc) -> None:
        bar = tk.Frame(parent, bg=theme.BG)
        bar.pack(fill="x", pady=(0, 6))
        self.search = w.SearchEntry(bar, "filter queries ...", width=28,
                                    on_change=self._set_query)
        self.search.pack(side="left")
        tk.Label(bar, text="every lookup seen on the poisoned path",
                 bg=theme.BG, fg=theme.MUTED, font=theme.FONT_UI_XS
                 ).pack(side="left", padx=(10, 0))

        self.query_table = w.DataTable(
            parent,
            columns=[("time", "Time", 86), ("client", "Client", 128),
                     ("query", "Query", 260), ("answer", "Answer", 200)],
            height=20, max_rows=3000,
            context_provider=self._query_context,
            empty_text="no DNS queries yet",
        )
        self.query_table.pack(fill="both", expand=True)

    # -- data --------------------------------------------------------------- #
    def _default_ip(self) -> str:
        info = self.session.info
        return info.ip if info and info.ip else ""

    def _dns(self):
        return self.session.forwarder.dns if self.session.forwarder else None

    def on_show(self) -> None:
        super().on_show()
        self.refresh_rules()
        if not self.query_table.ids():
            for entry in self.session.dns_log[-1000:]:
                self._add_query(entry)
            # Passive capture sees DNS without interception; fold those names
            # into the same log so the view is useful before elevation too.
            try:
                rows = [r for r in self.session.web.snapshot()
                        if r.get("proto") == "DNS"]
            except Exception:
                rows = []
            for row in reversed(rows[-1000:]):
                self._add_query({"time": row.get("time", ""),
                                 "src": row.get("client", ""),
                                 "query": row.get("host", "")})
        self._update_count()

    def feed(self, kind: str, data: Any, ts: float | None = None) -> None:
        if kind == "web" and isinstance(data, dict) and data.get("proto") == "DNS":
            self._add_query({"time": data.get("time", ""),
                             "src": data.get("client", ""),
                             "query": data.get("host", "")})
            self._update_count()
            return
        if kind != "dns" or not isinstance(data, dict):
            return
        self._add_query(data)
        self._update_count()
        if data.get("spoofed_to"):
            host = str(data.get("query", ""))
            self._hits[host] = self._hits.get(host, 0) + 1
            if host in self._hits and self.rules_table.tree.exists(host):
                self.rules_table.update_row(
                    host, (host, self._rules.get(host, "-"), self._hits[host]))

    def _add_query(self, data: dict[str, Any]) -> None:
        query = str(data.get("query") or "-")
        src = str(data.get("src") or "-")
        spoofed = data.get("spoofed_to")
        sig = f"{src}|{query}"
        now = time.time()
        if not spoofed and now - self._seen.get(sig, 0.0) < 30.0:
            return
        self._seen[sig] = now
        if len(self._seen) > 4000:
            oldest = sorted(self._seen.items(), key=lambda kv: kv[1])[:1000]
            for key, _ in oldest:
                self._seen.pop(key, None)
        self._seq += 1
        iid = f"q{self._seq}"
        answer = spoofed or "forwarded"
        values = (data.get("time") or "", src, query, answer)
        self.query_table.add_row(iid, values,
                                 tags=("dns_spoof",) if spoofed else ("dns",),
                                 sort={"time": self._seq, "query": query})
        if self._query_filter:
            self._apply_query_filter()
        else:
            self.query_table.scroll_to_end()

    def _update_count(self) -> None:
        self.count_label.configure(
            text=f"{len(self.query_table.ids())} queries · "
                 f"{self.session.stats.dns_hits} spoofed")

    # -- rules -------------------------------------------------------------- #
    def refresh_rules(self) -> None:
        dns = self._dns()
        self._rules = dns.snapshot() if dns else {}
        try:
            self._hits = dns.hits() if dns else {}
        except Exception:
            self._hits = {}
        if dns:
            self.mode_seg.set(dns.mode)
            self.enable_var.set(bool(dns.enabled))
            self.enable_switch.set(bool(dns.enabled))
            self.state_label.configure(
                text=f"active · {len(self._rules)} rule(s) · mode {dns.mode}"
                if dns.enabled else "spoofing disabled",
                fg=theme.GREEN if dns.enabled else theme.ORANGE)
        else:
            self.state_label.configure(text="no interface - DNS control idle",
                                       fg=theme.ORANGE)
        if not self.ip_var.get():
            self.ip_var.set(self._default_ip())
        self._render_rules()

    def _render_rules(self) -> None:
        for iid in list(self.rules_table.ids()):
            if iid not in self._rules:
                self.rules_table.remove_row(iid)
        for host, answer in self._rules.items():
            self.rules_table.add_row(
                host, (host, answer, self._hits.get(host, 0)),
                tags=("dns_spoof",), sort={"hits": self._hits.get(host, 0)})

    def _set_mode(self, mode: str) -> None:
        dns = self._dns()
        if not dns:
            self.toast("no interface configured yet", "warn")
            return
        dns.mode = mode
        self.session.bus.emit("rule", {"dns": dns.snapshot()})
        self.state_label.configure(text=f"mode {mode}")
        self.toast(f"DNS mode: {mode}", "info")

    def _set_enabled(self, value: bool) -> None:
        dns = self._dns()
        if not dns:
            self.enable_var.set(False)
            self.enable_switch.set(False)
            self.toast("no interface configured yet", "warn")
            return
        dns.enabled = bool(value)
        self.session.bus.emit("rule", {"dns": dns.snapshot()})
        self.refresh_rules()

    def _add_rule(self) -> None:
        host = self.host_var.get().strip()
        ip = self.ip_var.get().strip()
        if not host:
            self.toast("enter a domain (or * for every lookup)", "warn")
            return
        if not util.is_valid_ipv4(ip):
            self.toast("enter a valid IPv4 answer", "warn")
            return
        if not self._dns():
            self.toast("wait for interface detection first", "warn")
            return
        ok = self.session.add_dns_rule(host, ip)
        if not ok:
            self.toast("could not add that rule (invalid domain or IP)", "error")
            return
        dns = self._dns()
        if dns:
            dns.enabled = True
        self.host_var.set("")
        self.refresh_rules()
        self.toast(f"{host} -> {ip}", "good")

    def _wildcard(self) -> None:
        ip = self.ip_var.get().strip() or self._default_ip()
        if not util.is_valid_ipv4(ip):
            self.toast("set a valid answer address first", "warn")
            return
        if not self._dns():
            self.toast("wait for interface detection first", "warn")
            return
        self.session.add_dns_rule("*", ip)
        self._dns().enabled = True
        self.refresh_rules()
        self.toast(f"every lookup now answers {ip}", "warn")

    def _remove_wildcard(self) -> None:
        self.session.remove_dns_rule("*")
        self.refresh_rules()

    def _remove_selected(self) -> None:
        host = self.rules_table.first()
        if not host:
            self.toast("select a rule first", "warn")
            return
        self.session.remove_dns_rule(host)
        self.refresh_rules()

    def _clear_rules(self) -> None:
        self.session.clear_dns_rules()
        self.refresh_rules()
        self.toast("DNS rules cleared", "good")

    def _rule_context(self, iid: str) -> list[Any]:
        answer = self._rules.get(iid, "")
        return [
            ("Copy domain", lambda: self._copy(iid)),
            ("Copy answer", lambda: self._copy(answer)),
            ("Remove rule", lambda: (self.session.remove_dns_rule(iid),
                                     self.refresh_rules())),
        ]

    def _clear_log(self) -> None:
        self.session.dns_log.clear()
        self.query_table.clear()
        self._update_count()
        self.toast("query log cleared", "good")

    # -- query filter ------------------------------------------------------- #
    def _set_query(self, text: str) -> None:
        self._query_filter = (text or "").lower().strip()
        self._apply_query_filter()

    def search_text(self, text: str) -> None:
        self.search.set(text or "")
        self._set_query(text or "")

    def _apply_query_filter(self) -> None:
        if not self._query_filter:
            apply_filter(self.query_table, lambda iid, values: True)
            return
        apply_filter(
            self.query_table,
            lambda iid, values: any(self._query_filter in str(v).lower()
                                    for v in values),
        )

    def _query_context(self, iid: str) -> list[Any]:
        values = self.query_table.values(iid)
        query = values[2] if len(values) > 2 else ""
        client = values[1] if len(values) > 1 else ""
        return [
            ("Copy query", lambda: self._copy(query)),
            ("Redirect to this host", lambda: self._redirect(query)),
            ("Copy client", lambda: self._copy(client)),
        ]

    def _redirect(self, query: str) -> None:
        ip = self.ip_var.get().strip() or self._default_ip()
        if not query or not util.is_valid_ipv4(ip):
            self.toast("set an answer address first", "warn")
            return
        self.session.add_dns_rule(query, ip)
        self.refresh_rules()
        self.toast(f"{query} -> {ip}", "good")

    def _copy(self, text: str) -> None:
        try:
            self.clipboard_clear()
            self.clipboard_append(text or "")
            self.toast("copied", "good")
        except Exception:
            pass

    def poll(self) -> None:
        if self.visible:
            self._update_count()
