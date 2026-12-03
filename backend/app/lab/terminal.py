"""Browser terminal: a restricted command interpreter.

There is NO shell and NO operating-system command execution here. Every
command is parsed with shlex and mapped to an engine/gateway function that is
already restricted to the lab topology.
"""
from __future__ import annotations

import json
import shlex

from labsvc.topology import NODES

from ..models import User
from .engine import ActionError, engine
from .gateway import GatewayBlocked

COMMON = {
    "help": "show this help",
    "whoami": "show your identity and role",
    "nodes": "list lab hosts",
    "status": "round / score status",
}
RED = {
    "discover": "host discovery in 10.66.0.0/24",
    "scan <node> [--nmap]": "service/version scan of a lab host",
    "banner <node> <port>": "grab a service banner",
    "http <node> <path> [k=v ...]": "HTTP GET to web-01 (port 80) or test-01 (port 8080)",
    "login <db|ftp> <user> <password>": "credential test (db-01 / test-01)",
    "analyze <node>": "automated configuration analysis",
    "submit <node> <category> <evidence...>": "submit a finding",
}
BLUE = {
    "alerts": "list newest alerts",
    "ack <alert_id>": "acknowledge an alert",
    "logs [node] [n]": "show lab telemetry",
    "audit <node>": "host audit through the node agent",
    "fw list | fw block <node> <port> | fw unblock <rule_id>": "manage firewall",
    "waf on|off": "toggle web application firewall",
    "fix <action>": "apply a remediation action",
    "rule <name> on|off": "toggle an IDS rule",
}


def _table(rows: list[list[str]]) -> str:
    if not rows:
        return "(empty)"
    widths = [max(len(str(r[i])) for r in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(str(c).ljust(w) for c, w in zip(r, widths)) for r in rows)


async def run(user: User, line: str) -> str:
    try:
        argv = shlex.split(line.strip())
    except ValueError as exc:
        return f"parse error: {exc}"
    if not argv:
        return ""
    cmd, args = argv[0].lower(), argv[1:]
    role = user.role
    try:
        if cmd == "help":
            sections = [("General", COMMON)] + ([("Red Team", RED)] if role in ("red", "admin") else []) + \
                       ([("Blue Team", BLUE)] if role in ("blue", "admin") else [])
            return "\n\n".join(f"{t}:\n" + "\n".join(f"  {k:<45} {v}" for k, v in d.items()) for t, d in sections)
        if cmd == "whoami":
            return f"{user.username} ({user.display_name}) role={role} level={1 + int((user.xp / 100) ** 0.5)} xp={user.xp}"
        if cmd == "nodes":
            rows = [["NODE", "IP", "ROLE", "STATUS"]]
            for nid, spec in NODES.items():
                rows.append([nid, spec["ip"], spec["name"], "up" if engine.node_health.get(nid, {}).get("online") else "down"])
            return _table(rows)
        if cmd == "status":
            r = engine.round_public()
            return json.dumps(r, indent=2) if r else "No round running (lobby)."

        if role in ("red", "admin"):
            if cmd == "discover":
                hosts = await engine.red_discover(user)
                return _table([["IP", "NODE", "OPEN"]] + [[h["ip"], h["node"] or "?", ",".join(map(str, h["open"])) or h["via"]]
                                                         for h in hosts])
            if cmd == "scan" and args:
                res = await engine.red_scan(user, args[0], "--nmap" in args)
                rows = [["PORT", "STATE", "SERVICE", "VERSION"]] + [[p["port"], p["state"], p["service"], p["banner"]]
                                                                    for p in res["ports"] if p["state"] != "closed"]
                return f"{res['engine']} {res['node']} ({res['ip']})\n" + _table(rows) + (f"\n{res['note']}" if res.get("note") else "")
            if cmd == "banner" and len(args) == 2:
                return await engine.gateway.tcp_exchange(args[0], int(args[1]), [], "red") or "(no banner)"
            if cmd == "http" and len(args) >= 2:
                port = 80 if args[0] == "web-01" else 8080
                params = dict(a.split("=", 1) for a in args[2:] if "=" in a)
                res = await engine.red_web(user, args[0], port, args[1], params)
                hdr = "\n".join(f"{k}: {v}" for k, v in res["headers"].items())
                return f"HTTP {res['status']}\n{hdr}\n\n{res['body'][:4000]}" + (f"\n\n# {res['note']}" if res.get("note") else "")
            if cmd == "login" and len(args) == 3:
                node = "db-01" if args[0] == "db" else "test-01"
                res = await engine.red_service_login(user, node, args[0], args[1], args[2])
                return res["transcript"]
            if cmd == "analyze" and args:
                rows = [["CHECK", "TARGET", "RESULT"]] + [[c["check"], c["target"], c["result"]]
                                                         for c in await engine.red_config_analysis(user, args[0])]
                return _table(rows)
            if cmd == "submit" and len(args) >= 3:
                res = await engine.submit_finding(user, args[0], args[1], " ".join(args[2:]))
                return f"[{res['status'].upper()}] {res['message']} (+{res['points']})"

        if role in ("blue", "admin"):
            from sqlalchemy import select

            from ..db import SessionLocal
            from ..models import Alert, LabLog

            if cmd == "alerts":
                async with SessionLocal() as db:
                    rows = (await db.execute(select(Alert).order_by(Alert.id.desc()).limit(15))).scalars().all()
                return _table([["ID", "SEV", "STATUS", "NODE", "TITLE"]] +
                              [[a.id, a.severity, a.status, a.node or "", a.title[:70]] for a in rows])
            if cmd == "ack" and args:
                res = await engine.ack_alert(user, int(args[0]))
                return f"alert #{args[0]} acknowledged (+{res['points']})"
            if cmd == "logs":
                node = args[0] if args and args[0] in NODES else None
                n = int(args[-1]) if args and args[-1].isdigit() else 20
                async with SessionLocal() as db:
                    q = select(LabLog).order_by(LabLog.id.desc()).limit(min(n, 200))
                    if node:
                        q = q.where(LabLog.node == node)
                    rows = (await db.execute(q)).scalars().all()
                return "\n".join(f"{r.ts:%H:%M:%S} {r.node:<8} {r.type:<12} {r.summary}" for r in reversed(rows)) or "(no logs)"
            if cmd == "audit" and args:
                res = await engine.audit_node(user, args[0])
                issue = res["new_issue"]
                return (f"services: " + ", ".join(f"{s['port']}/{s['proto']} '{s['banner']}'{'' if s['enabled'] else ' [stopped]'}"
                                                   for s in res["services"]) +
                        (f"\nNEW ISSUE: [{issue['severity']}] {issue['title']}\n  fix: {issue['fix']}\n  action: fix {issue['action']}"
                         if issue else "\nno new issues identified"))
            if cmd == "fw":
                if args[:1] == ["list"] or not args:
                    return _table([["ID", "NODE", "PORT", "BY"]] + [[r["id"], r["node"], r["port"] or "ALL", r["by"]]
                                                                   for r in engine.state.get("firewall", [])])
                if args[0] == "block" and len(args) == 3:
                    r = await engine.firewall_add(user, args[1], int(args[2]))
                    return f"rule #{r['id']} added"
                if args[0] == "unblock" and len(args) == 2:
                    await engine.firewall_remove(user, int(args[1]))
                    return "rule removed"
            if cmd == "waf" and args and args[0] in ("on", "off"):
                await engine.set_waf(user, args[0] == "on")
                return f"WAF {args[0]}"
            if cmd == "fix" and args:
                res = await engine.remediate(user, args[0])
                return f"remediation applied (+{res['points']})"
            if cmd == "rule" and len(args) == 2:
                await engine.set_rule(user, args[0], args[1] == "on")
                return f"rule {args[0]} {args[1]}"
        return f"{cmd}: command not found or not permitted for role '{role}'. Type 'help'."
    except (ActionError, GatewayBlocked) as exc:
        return f"error: {exc}"
    except (OSError, TimeoutError) as exc:
        return f"connection error: {type(exc).__name__} {exc}"
    except (ValueError, IndexError):
        return "usage error. Type 'help'."
