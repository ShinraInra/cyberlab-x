"""IDS / SIEM correlation rules evaluated on real telemetry from lab nodes."""
from __future__ import annotations

import re
import time
import urllib.parse
from collections import defaultdict, deque

RULES: dict[str, dict] = {
    "honeypot_touch": dict(title="Honeypot interaction", severity="critical", default=True, locked=True,
                           description="Any connection to the decoy host hp-01."),
    "port_scan": dict(title="Port scan detected", severity="high", default=True,
                      description=">= 6 distinct ports touched on one host from one source within 20s."),
    "bruteforce": dict(title="Authentication brute force", severity="high", default=True,
                       description=">= 3 failed logins on one service within 60s."),
    "sqli_signature": dict(title="SQL injection attempt", severity="critical", default=False,
                           description="SQL meta-characters / UNION SELECT in HTTP parameters."),
    "xss_signature": dict(title="Cross-site scripting attempt", severity="high", default=False,
                          description="Script tags / event handlers in HTTP parameters."),
    "sensitive_file": dict(title="Sensitive file access", severity="high", default=False,
                           description="Requests for dotfiles, backups or config files."),
    "idor_enum": dict(title="Object enumeration (IDOR)", severity="medium", default=False,
                      description="Access to other users' objects via the profile API."),
    "anon_login": dict(title="Anonymous / default credential login", severity="high", default=False,
                       description="Successful anonymous FTP or default DB login."),
}

# which vulnerability an acknowledged alert helps Blue identify
RULE_REVEALS = {
    "sqli_signature": ["web-sqli"], "xss_signature": ["web-xss"], "idor_enum": ["web-idor"],
    "anon_login": ["test-ftp-anon", "db-weak-auth"],
}
SENSITIVE_PATHS = {"/.env": "web-env", "/backup/config.bak": "web-backup", "/backup/": "web-backup",
                   "/files/config.yml": "test-perms", "/.git/config": None}

SQLI_RE = re.compile(r"('|%27)|(\bunion\b.*\bselect\b)|(--)|(\bor\b\s+\d+\s*=\s*\d+)|sqlite_master", re.I)
XSS_RE = re.compile(r"<\s*script|on(error|load|mouseover)\s*=|javascript:|<\s*img|<\s*svg", re.I)
BLUE_AUDITOR_UA = "CyberLab-Blue-Auditor"


class Detector:
    def __init__(self) -> None:
        self.conn_window: dict[tuple, deque] = defaultdict(deque)
        self.fail_window: dict[tuple, deque] = defaultdict(deque)

    def reset(self) -> None:
        self.conn_window.clear()
        self.fail_window.clear()

    def evaluate(self, ev: dict, enabled: dict[str, bool]) -> list[dict]:
        """Return alert dicts {rule, severity, node, title, details} for one telemetry event."""
        out: list[dict] = []
        node, etype, src = ev.get("node"), ev.get("type"), ev.get("src", "?")
        now = ev.get("ts", time.time())

        def fire(rule: str, title: str, **details):
            if enabled.get(rule, RULES[rule]["default"]) or RULES[rule].get("locked"):
                out.append({"rule": rule, "severity": RULES[rule]["severity"], "node": node, "title": title,
                            "details": {"src": src, **details}})

        if ev.get("ua", "").startswith(BLUE_AUDITOR_UA):
            return out  # Blue Team's own authorised audit traffic

        if ev.get("honeypot"):
            fire("honeypot_touch", f"Decoy {node}:{ev.get('port')} touched by {src}",
                 port=ev.get("port"), type=etype, data=ev.get("data") or ev.get("user"))

        if etype == "fw_sweep":
            fire("port_scan", f"Network sweep of {ev.get('targets')} from {src} ({ev.get('live')} hosts answered)",
                 ports=ev.get("ports"))

        if etype in ("tcp_connect", "http_access", "fw_conn"):
            key = (src, node)
            q = self.conn_window[key]
            q.append((now, ev.get("port")))
            while q and q[0][0] < now - 20:
                q.popleft()
            distinct = {p for _, p in q}
            if len(distinct) >= 6:
                fire("port_scan", f"Port scan against {node} from {src}", ports=sorted(distinct))
                q.clear()

        if etype == "auth_attempt":
            if ev.get("success") and (ev.get("proto") in ("ftp", "db")):
                fire("anon_login", f"{ev.get('proto').upper()} login as '{ev.get('user')}' succeeded on {node}",
                     user=ev.get("user"), proto=ev.get("proto"))
            elif not ev.get("success"):
                key = (src, node, ev.get("port"))
                q = self.fail_window[key]
                q.append(now)
                while q and q[0] < now - 60:
                    q.popleft()
                if len(q) >= 3:
                    fire("bruteforce", f"Brute force on {node}:{ev.get('port')} ({ev.get('proto')})",
                         attempts=len(q), last_user=ev.get("user"))
                    q.clear()

        if etype == "http_access":
            path = ev.get("path", "")
            query = urllib.parse.unquote_plus(ev.get("query", "") or "")
            if SQLI_RE.search(query):
                fire("sqli_signature", f"SQLi pattern in {path} on {node}", path=path, query=query[:300])
            if XSS_RE.search(query):
                fire("xss_signature", f"XSS pattern in {path} on {node}", path=path, query=query[:300])
            if path in SENSITIVE_PATHS or path.startswith("/.git") or path.endswith(".bak"):
                fire("sensitive_file", f"Sensitive path {path} requested on {node} (HTTP {ev.get('status')})",
                     path=path, status=ev.get("status"), reveals=SENSITIVE_PATHS.get(path))
            m = re.match(r"^/api/profile/(\d+)$", path)
            if m and m.group(1) != "2":
                fire("idor_enum", f"Profile #{m.group(1)} accessed by non-owner on {node}", path=path,
                     status=ev.get("status"))
        return out


def summarize(ev: dict) -> str:
    t = ev.get("type")
    if t == "http_access":
        q = ("?" + ev["query"]) if ev.get("query") else ""
        return f'{ev.get("src")} "{ev.get("method")} {ev.get("path")}{q}" {ev.get("status")}'[:300]
    if t == "auth_attempt":
        return f'{ev.get("src")} {ev.get("proto")} login user={ev.get("user")!r} -> {"OK" if ev.get("success") else "FAIL"}'
    if t == "service_data":
        return f'{ev.get("src")} sent {ev.get("proto")} data: {str(ev.get("data"))[:120]!r}'
    if t == "fw_conn":
        extra = f" rule={ev.get('rule')}" if ev.get("rule") else ""
        return f'fw-01: {ev.get("src")} -> {ev.get("node")}:{ev.get("port")} {ev.get("result")}{extra}'
    if t == "fw_sweep":
        return f'fw-01: sweep {ev.get("targets")} ports={ev.get("ports")} live={ev.get("live")}'
    if t == "tcp_connect":
        return f'{ev.get("src")} -> :{ev.get("port")} ({ev.get("proto")})'
    return str(ev)[:300]
