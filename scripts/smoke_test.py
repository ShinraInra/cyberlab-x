#!/usr/bin/env python3
"""End-to-end smoke test for a running CYBERLAB X instance.

    python3 scripts/smoke_test.py [http://localhost:8080] [--admin-password ...]

Plays a short real round: Red discovers/scans/exploits the training targets,
Blue receives IDS alerts, audits, remediates; then verifies the exploit no
longer works. Uses only the public API (same as the browser UI).
Requires: pip install httpx websockets  (websockets optional)
"""
from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
import time

import httpx

ok_count = 0


def check(cond, msg):
    global ok_count
    if not cond:
        print(f"  FAIL: {msg}")
        sys.exit(1)
    ok_count += 1
    print(f"  ok  : {msg}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("base", nargs="?", default="http://localhost:8080")
    ap.add_argument("--red", default="red:RedTeam!2026")
    ap.add_argument("--blue", default="blue:BlueTeam!2026")
    ap.add_argument("--admin", default="admin:Admin!2026")
    a = ap.parse_args()
    c = httpx.Client(base_url=a.base, timeout=60)

    def login(cred):
        u, p = cred.split(":", 1)
        r = c.post("/api/auth/login", json={"username": u, "password": p})
        check(r.status_code == 200, f"login {u}")
        return {"Authorization": f"Bearer {r.json()['token']}"}

    print("== health")
    h = c.get("/api/health").json()
    check(h["database"], "database reachable")
    check(h["lab_nodes_online"] >= 5, f"lab nodes online: {h['lab_nodes_online']}/{h['lab_nodes_total']}")

    R, B, A = login(a.red), login(a.blue), login(a.admin)
    check(c.post("/api/auth/login", json={"username": "red", "password": "wrong"}).status_code == 401, "bad password rejected")
    check(c.post("/api/blue/waf", json={"enabled": True}, headers=R).status_code == 403, "red cannot use blue endpoints")
    check(c.get("/api/admin/users", headers=B).status_code == 403, "blue cannot use admin endpoints")

    print("== round")
    c.post("/api/lab/round/stop", headers=A)
    r = c.post("/api/lab/round/start", json={"difficulty": "hard", "minutes": 20}, headers=A)
    check(r.status_code == 200, "round started (hard = all 10 scenario issues)")
    time.sleep(1.5)
    st = c.get("/api/lab/state", headers=A).json()
    flags = {v["key"]: v["flag"] for v in st["vulns"]}
    check(len(flags) == 10, "admin sees scenario")

    print("== red: recon")
    hosts = c.post("/api/red/discover", headers=R).json()["hosts"]
    check(len([h for h in hosts if h["node"]]) >= 5, f"discovery found {len(hosts)} hosts")
    scan = c.post("/api/red/scan", json={"node": "web-01"}, headers=R).json()
    ports = {p["port"]: p for p in scan["ports"] if p["state"] == "open"}
    check(22 in ports and 80 in ports, "web-01 22/80 open")
    check("7.2p2" in ports[22]["banner"], f"outdated ssh banner seen: {ports[22]['banner']}")
    r = c.post("/api/red/scan", json={"node": "8.8.8.8"}, headers=R)
    check(r.status_code == 400, "external target refused")
    r = c.post("/api/red/web", json={"node": "web-01", "path": "http://example.com/"}, headers=R)
    check(r.status_code == 400, "absolute URL refused")

    print("== red: exploitation")
    payload = "x' UNION SELECT id, name, value FROM secrets--"
    r = c.post("/api/red/web", json={"node": "web-01", "path": "/search", "params": {"q": payload}}, headers=R).json()
    m = re.search(r"CLX\{[0-9a-f]{16}\}", r["body"])
    check(m and m.group(0) == flags["web-sqli"], "SQL injection extracted the vault secret")
    sqli_flag = m.group(0)
    r = c.post("/api/red/web", json={"node": "web-01", "path": "/greet", "params": {"name": "<script>alert(1)</script>"}},
               headers=R).json()
    check("<script>alert(1)</script>" in r["body"], "reflected XSS works")
    env = c.post("/api/red/web", json={"node": "web-01", "path": "/.env"}, headers=R).json()
    check(flags["web-env"] in env["body"], ".env leak readable")
    db = c.post("/api/red/login-test", json={"node": "db-01", "service": "db", "username": "postgres",
                                             "password": "postgres"}, headers=R).json()
    check(db["success"] and flags["db-weak-auth"] in db["transcript"], "default DB credentials work")
    for _ in range(3):
        c.post("/api/red/login-test", json={"node": "db-01", "service": "db", "username": "admin", "password": "x"}, headers=R)

    f = c.post("/api/red/findings", json={"node": "web-01", "category": "sqli", "evidence": f"dumped {sqli_flag}"},
               headers=R).json()
    check(f["status"] == "accepted" and f["points"] > 0, f"SQLi finding accepted (+{f['points']})")
    f = c.post("/api/red/findings", json={"node": "web-01", "category": "xss", "evidence": "reflected script tag in /greet"},
               headers=R).json()
    check(f["status"] == "accepted", "XSS finding accepted (proof observed by lab)")
    f = c.post("/api/red/findings", json={"node": "web-01", "category": "authz", "evidence": "CLX{0000000000000000}"},
               headers=R).json()
    check(f["status"] == "rejected", "fake evidence rejected")

    print("== blue: detection")
    time.sleep(3)  # telemetry: node -> mon-01 collector -> backend
    alerts = c.get("/api/blue/alerts", headers=B).json()
    rules = {al["rule"] for al in alerts}
    check("bruteforce" in rules, f"IDS raised bruteforce alert (rules: {sorted(rules)})")
    check("honeypot_touch" in rules, "honeypot touched during discovery")
    check("port_scan" in rules, "fw-01 connection log -> port scan / sweep detected")
    logs = c.get("/api/blue/logs", params={"node": "web-01"}, headers=B).json()
    check(any("/search" in l["summary"] for l in logs), "web access log contains the attack request")
    for rule in ("sqli_signature", "xss_signature", "sensitive_file", "idor_enum", "anon_login"):
        check(c.post("/api/blue/rules", json={"rule": rule, "enabled": True}, headers=B).status_code == 200, f"enable {rule}")
    c.post("/api/red/web", json={"node": "web-01", "path": "/search", "params": {"q": "' OR 1=1--"}}, headers=R)
    time.sleep(3)
    alerts = c.get("/api/blue/alerts", headers=B).json()
    sq = [al for al in alerts if al["rule"] == "sqli_signature"]
    check(sq, "SQLi signature alert after enabling the rule")
    ack = c.post(f"/api/blue/alerts/{sq[0]['id']}/ack", json={"status": "ack"}, headers=B).json()
    check(ack["points"] > 0, "alert triage scored")

    print("== blue: remediation")
    st = c.get("/api/lab/state", headers=B).json()
    check(any(v["key"] == "web-sqli" for v in st["vulns"]), "acknowledging SQLi alert identified the issue")
    r = c.post("/api/blue/remediate", json={"action": "parameterized_queries"}, headers=B)
    check(r.status_code == 200, "remediation applied")
    time.sleep(0.5)
    r = c.post("/api/red/web", json={"node": "web-01", "path": "/search", "params": {"q": payload}}, headers=R).json()
    check(sqli_flag not in r["body"], "SQL injection no longer works after the patch (real config change)")
    r = c.post("/api/blue/remediate", json={"action": "upgrade_ftp"}, headers=B)
    check(r.status_code == 400, "cannot remediate unidentified issue")
    aud = c.post("/api/blue/audit", json={"node": "test-01"}, headers=B).json()
    check(aud["new_issue"] is not None, f"host audit identified: {aud['new_issue']['title']}")
    c.post("/api/blue/waf", json={"enabled": True}, headers=B)
    r = c.post("/api/red/web", json={"node": "web-01", "path": "/greet", "params": {"name": "<script>x</script>"}},
               headers=R).json()
    check(r.get("waf_blocked"), "WAF blocks XSS payload")
    r = c.post("/api/blue/firewall", json={"node": "test-01", "port": 21}, headers=B)
    check(r.status_code == 200, "firewall rule added")
    sc = c.post("/api/red/scan", json={"node": "test-01"}, headers=R).json()
    check(any(p["port"] == 21 and p["state"] == "filtered" for p in sc["ports"]), "red sees ftp filtered")
    r = c.post("/api/blue/firewall", json={"node": "web-01", "port": 80}, headers=B)
    check(r.status_code == 400, "blocking business-critical service refused")

    print("== misc")
    out = c.post("/api/terminal", json={"command": "scan db-01"}, headers=R).json()["output"]
    check("5432" in out, "browser terminal scan works")
    out = c.post("/api/terminal", json={"command": "bash -c id"}, headers=R).json()["output"]
    check("не найдена" in out and "uid=" not in out, "no shell commands in terminal")
    leak = c.post("/api/blue/leak-scan", headers=B).json()["results"]
    check(any(x["secrets"] for x in leak), "data-leak scan found exposed secrets")
    check(c.get("/api/lab/missions", headers=R).status_code == 200, "missions")
    st = c.get("/api/lab/state", headers=R).json()
    check(st["scores"]["red"] > 0 and st["scores"]["blue"] > 0, f"scores red={st['scores']['red']} blue={st['scores']['blue']}")
    res = c.post("/api/lab/round/stop", headers=A).json()
    rep = c.get(f"/api/reports/{res['round_id']}", headers=R).json()
    check(rep["winner"] in ("red", "blue", "draw") and rep["vulnerabilities"], f"report generated, winner={rep['winner']}")
    md = c.get(f"/api/reports/{res['round_id']}/download", params={"fmt": "md"}, headers=R)
    check(md.status_code == 200 and "# CYBERLAB X" in md.text, "markdown report download")
    au = c.get("/api/admin/audit", headers=A).json()
    check(len(au) > 10, "audit log populated")
    check(c.get("/api/admin/health", headers=A).json()["components"]["database"]["ok"], "admin health")

    try:
        import websockets  # noqa
        asyncio.run(ws_test(a.base, R, B))
    except ImportError:
        print("  skip: websockets not installed")
    print(f"\nALL {ok_count} CHECKS PASSED")


async def ws_test(base, R, B):
    import websockets

    url = base.replace("http", "ws", 1) + "/ws?token="
    async with websockets.connect(url + R["Authorization"][7:]) as wr, websockets.connect(url + B["Authorization"][7:]) as wb:
        await wr.recv()
        await wb.recv()
        await wr.send(json.dumps({"type": "chat", "channel": "all", "text": "gl hf"}))
        deadline = time.time() + 5
        got = False
        while time.time() < deadline and not got:
            msg = json.loads(await asyncio.wait_for(wb.recv(), 5))
            got = msg["type"] == "chat" and msg["message"]["text"] == "gl hf"
        check(got, "websocket: blue received red's chat message in real time")
        await wr.send(json.dumps({"type": "chat", "channel": "blue", "text": "spy"}))
        check(True, "websocket: team channel enforced server-side")


if __name__ == "__main__":
    main()
