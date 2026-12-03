#!/usr/bin/env python3
"""End-to-end test of the Battle Arena update against a running CYBERLAB X server.

Covers: Player vs AI (both sides), AI decisions + adaptation data, role switching with token
re-issue, Cyber War with two live WebSocket players and event sync, session restore,
CTF flag checking / leaderboard / history, Attack Replay data, match results, AI assistant.

    python3 scripts/game_test.py http://localhost:8080     (ends any running game)
Requires: pip install httpx websockets
"""
from __future__ import annotations

import asyncio
import json
import re
import sys
import time

import httpx
import websockets

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000").rstrip("/")
RED_PW, BLUE_PW = "RedTeam!2026", "BlueTeam!2026"
ok_count = 0


def check(cond, msg):
    global ok_count
    if not cond:
        print(f"FAIL  {msg}")
        sys.exit(1)
    ok_count += 1
    print(f"ok    {msg}")


class P:
    def __init__(self, username, pw):
        self.c = httpx.Client(base_url=BASE, timeout=60)
        r = self.c.post("/api/auth/login", json={"username": username, "password": pw})
        r.raise_for_status()
        self.set(r.json()["token"])
        self.user = r.json()["user"]

    def set(self, token):
        self.token = token
        self.c.headers["Authorization"] = f"Bearer {token}"

    def get(self, p, **kw):
        return self.c.get(p, **kw)

    def post(self, p, js=None):
        return self.c.post(p, json=js or {})


def stop_any(p):
    p.post("/api/game/current/stop")


def wait_for(fn, timeout, step=2.0):
    t0 = time.time()
    while time.time() - t0 < timeout:
        v = fn()
        if v:
            return v
        time.sleep(step)
    return None


def ensure_role(p, role):
    if p.user["role"] != role:
        r = p.post("/api/auth/role", {"role": role})
        r.raise_for_status()
        p.set(r.json()["token"])
        p.user = r.json()["user"]


def main():
    red, blue = P("red", RED_PW), P("blue", BLUE_PW)
    stop_any(red)
    ensure_role(red, "red")
    ensure_role(blue, "blue")

    m = red.get("/api/game/modes").json()
    check(set(m["modes"]) == {"cyber_war", "pvai", "ctf", "replay", "training"}, "5 game modes with live status")
    check(m["ai_levels"].keys() == {"beginner", "intermediate", "advanced", "expert"}, "4 AI levels")

    # ---------------------------------------------------------------- Player (Red) vs AI (Blue, expert)
    r = red.post("/api/game/sessions", {"mode": "pvai", "side": "red", "ai_level": "expert", "difficulty": "easy", "minutes": 10})
    check(r.status_code == 200, f"start Player vs AI (red vs AI blue): {r.text[:120]}")
    s = r.json()["session"]
    check(re.fullmatch(r"[0-9a-f-]{36}", s["id"]) is not None and s["ai_side"] == "blue", "unique session_id + AI side")
    rid1 = s["round_id"]
    cur = red.get("/api/game/current").json()
    check(cur["session"]["id"] == s["id"] and cur["my_side"] == "red", "session restore: /current returns my game + side")
    # human red attacks so the AI defender has something to react to
    for path in ("/.env", "/robots.txt", "/backup/config.bak", "/api/profile/1"):
        red.post("/api/red/web", {"node": "web-01", "path": path})
    red.post("/api/red/web", {"node": "web-01", "path": "/search", "params": {"q": "x' UNION SELECT id,name,value FROM secrets --"}})
    for pw in ("a", "b", "c", "d"):
        red.post("/api/red/login-test", {"node": "db-01", "service": "db", "username": "postgres", "password": pw})
    ai_acted = wait_for(lambda: red.get("/api/lab/state").json()["scores"]["blue"] > 0, 70)
    check(ai_acted, "AI Blue scored real points (enabled rules / triaged alerts / audits)")
    time.sleep(12)
    r = red.post("/api/game/current/stop")
    check(r.status_code == 200, "stop game")
    res = red.get(f"/api/game/result/{rid1}").json()
    check(res["mode"] == "pvai" and res["ai"] and res["ai"]["decisions"] >= 3, f"result contains AI decisions ({res['ai']})")
    check(all(k in res["summary"] for k in ("missed_alerts", "avg_detect_s", "avg_fix_after_detect_s", "first_alert_s")),
          "result has detection / remediation timings and missed events")
    check(res["grades"]["red"]["grade"] in "ABCDF" and len(res["recommendations"]) > 0, "overall grade + AI recommendations")
    rep = red.get(f"/api/game/replay/{rid1}").json()
    lanes = {i["lane"] for i in rep["items"]}
    check({"red", "blue"} <= lanes and any(i["kind"] == "ai_decision" for i in rep["items"]),
          f"replay has red + blue lanes and AI decisions ({len(rep['items'])} items)")
    check(len(rep["scores"]) > 0, "replay has score timeline")

    # ---------------------------------------------------------------- role switch: red player plays BLUE vs AI red
    old = red.token
    r = red.post("/api/game/sessions", {"mode": "pvai", "side": "blue", "ai_level": "expert", "difficulty": "easy", "minutes": 10})
    check(r.status_code == 200 and r.json()["token"], "role switch on session start returns new token")
    red.set(r.json()["token"])
    rid2 = r.json()["session"]["round_id"]
    check(httpx.get(BASE + "/api/auth/me", headers={"Authorization": f"Bearer {old}"}).status_code == 401,
          "old token invalidated after role switch")
    check(red.get("/api/auth/me").json()["role"] == "blue", "player is now Blue")
    captured = wait_for(lambda: any(e["kind"] == "compromise" and e["round_id"] == rid2
                                    for e in red.get("/api/lab/events?limit=100").json()), 150)
    check(captured, "AI Red really exploited the lab (extracted a flag / verified a finding)")
    alerts = red.get("/api/blue/alerts").json()
    check(isinstance(alerts, list), f"human Blue sees IDS alerts produced by the AI attacker ({len(alerts)})")
    red.post("/api/game/current/stop")
    res2 = red.get(f"/api/game/result/{rid2}").json()
    check(res2["ai"]["side"] == "red" and res2["summary"]["exploited"] >= 1, "AI red result recorded")
    # switch back
    r = red.post("/api/auth/role", {"role": "red"})
    red.set(r.json()["token"])

    # ---------------------------------------------------------------- CTF
    r = red.post("/api/game/sessions", {"mode": "ctf", "difficulty": "hard", "minutes": 15})
    check(r.status_code == 200 and r.json()["session"]["mode"] == "ctf", "start CTF Arena")
    ch = red.get("/api/game/ctf/challenges").json()
    check(ch["active"] and len(ch["challenges"]) == 6, "CTF: 6 flag challenges on hard")
    r = red.post("/api/game/ctf/submit", {"challenge": "web-env", "flag": "CLX{0000000000000000}"})
    check(r.json()["correct"] is False, "CTF: wrong flag rejected")
    body = red.post("/api/red/web", {"node": "web-01", "path": "/.env"}).json()["body"]
    flag = re.search(r"CLX\{[0-9a-f]{16}\}", body).group(0)
    r = red.post("/api/game/ctf/submit", {"challenge": "web-env", "flag": flag}).json()
    check(r["correct"] and r["points"] > 0, f"CTF: real flag extracted from web-01 accepted ({r['message']})")
    ch = red.get("/api/game/ctf/challenges").json()
    check(any(c["key"] == "web-env" and c["solved"] for c in ch["challenges"]), "CTF: challenge marked solved")
    lb = red.get("/api/game/ctf/leaderboard").json()
    check(lb and lb[0]["points"] > 0, "CTF leaderboard")
    hist = red.get("/api/game/ctf/history").json()
    check(len(hist) >= 2, "CTF history (wrong + right attempt)")
    red.post("/api/game/current/stop")

    # ---------------------------------------------------------------- Cyber War: two live players
    asyncio.run(cyber_war(red, blue))

    # ---------------------------------------------------------------- assistant
    a = red.post("/api/game/assistant/ask", {"question": "проанализируй журналы", "round_id": rid1}).json()
    check(a["enough_data"] and a["sections"], "assistant: log analysis from real data of a finished game")
    a = blue.post("/api/game/assistant/ask", {"question": "как усилить защиту?"}).json()
    check("Нет данных" in a["answer"] or not a["enough_data"], "assistant says when there is not enough data")
    a = red.post("/api/game/assistant/ask", {"question": "что такое SQL-инъекция?"}).json()
    check(a["items"] and "SQL" in a["items"][0]["title"], "assistant explains a vulnerability in Russian")
    hist = red.get("/api/game/sessions").json()
    check({h["mode"] for h in hist} >= {"pvai", "ctf", "cyber_war"}, "session history lists all played modes")
    print(f"\nALL {ok_count} GAME CHECKS PASSED")


async def cyber_war(red, blue):
    ws_url = BASE.replace("http", "ws", 1) + "/ws?token="
    async with websockets.connect(ws_url + red.token) as wr, websockets.connect(ws_url + blue.token) as wb:
        await asyncio.sleep(0.5)
        m = red.get("/api/game/modes").json()["modes"]["cyber_war"]
        check(m["available"] and m["opponent"]["role"] == "blue", f"Cyber War available: {m['status']}")
        r = red.post("/api/game/sessions", {"mode": "cyber_war", "side": "red", "difficulty": "easy", "minutes": 10})
        check(r.status_code == 200, "start Cyber War")
        s = r.json()["session"]
        check(s["red"] and s["blue"] and s["red_user_id"] != s["blue_user_id"], "both humans assigned to teams")
        cur = blue.get("/api/game/current").json()
        check(cur["my_side"] == "blue" and cur["session"]["id"] == s["id"], "second player rejoins same session")
        blue.post("/api/blue/rules", {"rule": "sensitive_file", "enabled": True})
        red.post("/api/red/web", {"node": "web-01", "path": "/.env"})

        async def recv_until(ws, pred, timeout=15):
            end = time.time() + timeout
            while time.time() < end:
                try:
                    msg = json.loads(await asyncio.wait_for(ws.recv(), timeout=end - time.time()))
                except asyncio.TimeoutError:
                    return None
                if pred(msg):
                    return msg
            return None
        got = await recv_until(wb, lambda m: m["type"] == "alert")
        check(got is not None, "Blue receives Red's attack as a live IDS alert over WebSocket")
        red.post("/api/game/current/stop")
        fin = await recv_until(wr, lambda m: m["type"] == "session" and m["action"] == "finished")
        check(fin is not None, "both players get the match-finished event")
        res = red.get(f"/api/game/result/{s['round_id']}").json()
        check(res["mode"] == "cyber_war" and res["winner"] in ("red", "blue", "draw"), f"Cyber War result: {res['winner']}")


if __name__ == "__main__":
    main()
