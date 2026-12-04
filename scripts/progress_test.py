#!/usr/bin/env python3
"""End-to-end test of progression features against a running CYBERLAB X server:
textbook + quizzes + practice, daily challenge + leaderboard, achievements, ranks, profile statistics,
monthly season, beginner guide, teacher mode (groups / assignments / progress) and a tournament series
with side swap. Ends any running game.

    python3 scripts/progress_test.py http://localhost:8080 [admin-password]
Requires: pip install httpx websockets
"""
from __future__ import annotations

import asyncio
import json
import re
import sys
import time
import uuid

import httpx
import websockets

BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://127.0.0.1:8000").rstrip("/")
ADMIN_PW = sys.argv[2] if len(sys.argv) > 2 else "Admin!2026"
FLAG = re.compile(r"CLX\{[0-9a-f]{16}\}")
n_ok = 0


def check(cond, msg):
    global n_ok
    if not cond:
        print(f"FAIL  {msg}")
        sys.exit(1)
    n_ok += 1
    print(f"ok    {msg}")


class P:
    def __init__(self, username, pw):
        self.c = httpx.Client(base_url=BASE, timeout=60)
        r = self.c.post("/api/auth/login", json={"username": username, "password": pw})
        r.raise_for_status()
        self.set(r.json()["token"], r.json()["user"])

    def set(self, token, user=None):
        self.token = token
        self.c.headers["Authorization"] = f"Bearer {token}"
        if user:
            self.user = user

    def get(self, p):
        return self.c.get(p)

    def post(self, p, js=None):
        return self.c.post(p, json=js or {})


def grab_flags(p):
    """Attacker extracts whatever flags the current scenario exposes on web-01 (real requests through fw-01)."""
    found = []
    for path, params, cat in (("/.env", {}, "secret-leak"), ("/backup/config.bak", {}, "secret-leak"),
                              ("/api/profile/1", {}, "authz"),
                              ("/search", {"q": "zz' UNION SELECT id,name,value FROM secrets --"}, "sqli")):
        body = p.post("/api/red/web", {"node": "web-01", "path": path, "params": params}).json().get("body", "")
        for f in FLAG.findall(body):
            found.append((cat, f))
    return found


def main():
    red, blue, admin = P("red", "RedTeam!2026"), P("blue", "BlueTeam!2026"), P("admin", ADMIN_PW)
    red.post("/api/game/current/stop")
    for p, role in ((red, "red"), (blue, "blue")):
        if p.user["role"] != role:
            r = p.post("/api/auth/role", {"role": role}).json()
            p.set(r["token"], r["user"])

    # ------------------------------------------------------------ ranks
    rk = red.get("/api/progress/ranks").json()
    check(rk["ranks"][0]["title"] == "Стажёр" and rk["ranks"][-1]["title"] == "Элита", "ranks from Стажёр to Элита")

    # ------------------------------------------------------------ textbook + quiz
    lessons = red.get("/api/progress/lessons").json()
    check(len(lessons) == 10, "textbook has a lesson for every vulnerability")
    key = lessons[0]["key"]
    les = red.get(f"/api/progress/lessons/{key}").json()
    check(len(les["quiz"]) == 5 and all("_answer" not in q and "answer" not in q for q in les["quiz"]),
          "quiz has 5 questions, correct answers are not sent to the client")
    r = red.post(f"/api/progress/lessons/{key}/quiz", {"answers": {}}).json()
    check(not r["passed"] and all("right_option" not in d for d in r["details"]), "failed quiz does not reveal answers")
    # find the right answers by trying each option of each question separately (server-side checking)
    ans = {}
    for q in les["quiz"]:
        for i in range(len(q["options"])):
            d = red.post(f"/api/progress/lessons/{key}/quiz", {"answers": {q["id"]: i}}).json()
            if next(x for x in d["details"] if x["id"] == q["id"])["correct"]:
                ans[q["id"]] = i
                break
    r = red.post(f"/api/progress/lessons/{key}/quiz", {"answers": ans}).json()
    check(r["passed"] and r["score"] == 5, f"quiz passed with all answers right ({r['message']})")

    # ------------------------------------------------------------ teacher mode
    tname = "teacher_" + uuid.uuid4().hex[:6]
    r = admin.post("/api/admin/users", {"username": tname, "display_name": "Учитель Тест", "password": "Teacher!2026x", "role": "teacher"})
    check(r.status_code == 200, "admin creates a teacher account")
    teacher = P(tname, "Teacher!2026x")
    check(red.post("/api/teacher/groups", {"name": "x1"}).status_code == 403, "students cannot use the teacher API")
    g = teacher.post("/api/teacher/groups", {"name": "Группа теста"}).json()
    check(red.post("/api/progress/groups/join", {"code": g["code"]}).status_code == 200, "student joins the group by code")
    # a lesson this student has not passed yet (so the test can be re-run on the same database)
    fresh = [l for l in lessons[1:] if not l["progress"]["passed"]] or lessons[1:]
    k2 = fresh[0]["key"]
    a1 = teacher.post(f"/api/teacher/groups/{g['id']}/assignments", {"title": "Урок 2", "kind": "lesson", "target": k2, "due_days": 7}).json()
    a2 = teacher.post(f"/api/teacher/groups/{g['id']}/assignments", {"title": "Задание дня", "kind": "daily"}).json()
    mine = [x for x in red.get("/api/progress/assignments").json() if x["group"]["id"] == g["id"]][0]
    check(len(mine["assignments"]) == 2, "student sees the new assignments")
    if not fresh[0]["progress"]["passed"]:
        check(not mine["assignments"][0]["done"], "lesson assignment is not done before the quiz")
    check(teacher.post("/api/game/sessions", {"mode": "pvai"}).status_code == 403, "teacher does not play games")

    # ------------------------------------------------------------ daily challenge (also completes the daily assignment)
    d = red.get("/api/progress/daily").json()
    check(d["key"] and d["title"], f"daily challenge of the day: {d['title']}")
    s = red.post("/api/progress/daily/start").json()
    check(s["session"]["mode"] == "daily", "daily challenge starts a real game session")
    ch = red.get("/api/game/ctf/challenges").json()
    check(len(ch["challenges"]) == 1 and ch["challenges"][0]["key"] == d["key"], "exactly the challenge of the day is active")
    red.post("/api/red/discover")
    gd = red.get("/api/progress/guide").json()
    check(gd["side"] == "red" and gd["steps"][0]["done"], "beginner guide ticks 'discovery' from the real action")
    flags = [f for _, f in grab_flags(red)]
    # flags of other node types (db / test-01) are taken through their own services
    if not flags:
        out = red.post("/api/red/login-test", {"node": "db-01", "service": "db", "username": "postgres", "password": "postgres"}).json()
        flags = FLAG.findall(out.get("transcript", ""))
    if not flags:
        out = red.post("/api/red/web", {"node": "test-01", "path": "/files"}).json().get("body", "")
        flags = FLAG.findall(out)
    solved = False
    for f in flags:
        r = red.post("/api/game/ctf/submit", {"challenge": d["key"], "flag": f}).json()
        if r.get("correct"):
            solved = True
            break
    if solved:
        time.sleep(1.5)
        d2 = red.get("/api/progress/daily").json()
        check(d2["solved"] and d2["leaderboard"] and d2["leaderboard"][0]["seconds"] >= 0, "daily leaderboard records the solve time")
        prof = red.get("/api/progress/me").json()
        check(any(a["key"] == "daily" and a["unlocked"] for a in prof["achievements"]), "achievement «Разминка» unlocked")
        st = teacher.get(f"/api/teacher/groups/{g['id']}").json()["students"][0]
        check(st["assignments"][str(a2["id"])]["done"], "teacher sees the daily assignment as done")
    else:
        print("skip  today's daily flag needs a path this test does not automate; daily solve checks skipped")
    red.post("/api/game/current/stop")

    # lesson assignment: pass the quiz of lesson 2
    q2 = red.get(f"/api/progress/lessons/{k2}").json()["quiz"]
    ans2 = {}
    for q in q2:
        for i in range(len(q["options"])):
            dd = red.post(f"/api/progress/lessons/{k2}/quiz", {"answers": {q["id"]: i}}).json()
            if next(x for x in dd["details"] if x["id"] == q["id"])["correct"]:
                ans2[q["id"]] = i
                break
    red.post(f"/api/progress/lessons/{k2}/quiz", {"answers": ans2})
    det = teacher.get(f"/api/teacher/groups/{g['id']}").json()
    st = next(s for s in det["students"] if s["username"] == "red")
    check(st["assignments"][str(a1["id"])]["done"] and st["totals"]["lessons_passed"] >= 2, "teacher sees the lesson assignment done")

    # ------------------------------------------------------------ lesson practice = training game with only that vulnerability
    r = red.post(f"/api/progress/lessons/{key}/practice").json()
    check(r["session"]["mode"] == "training", "practice starts a training game")
    st = red.get("/api/lab/state").json()
    check(st["round"]["vulns_total"] == 1, "practice lab has exactly the lesson's vulnerability")
    red.post("/api/game/current/stop")

    # ------------------------------------------------------------ profile + season
    prof = red.get("/api/progress/me").json()
    check(prof["rank"]["title"] and prof["totals"]["games"] >= 1 and prof["history"], "profile: rank, totals, history")
    check(isinstance(prof["topics"]["weak"], list) and (prof["topics"]["enough_data"] or prof["topics"]["note"]),
          "profile: strong/weak topics or an honest 'not enough data'")
    season = red.get("/api/progress/season").json()
    check(season["rules"] and any(row["user"] == red.user["display_name"] for row in season["table"]), "monthly season table")

    # ------------------------------------------------------------ tournament: bracket + Bo3 with side swap
    asyncio.run(tournament(red, blue))
    # the series swaps roles; give the demo accounts their usual sides back
    red.post("/api/game/current/stop")
    for p, role in ((red, "red"), (blue, "blue")):
        p.post("/api/auth/role", {"role": role})
    print(f"\nALL {n_ok} PROGRESS CHECKS PASSED")


async def tournament(red, blue):
    ws = BASE.replace("http", "ws", 1) + "/ws?token="
    async with websockets.connect(ws + red.token) as wr, websockets.connect(ws + blue.token) as wb:
        await asyncio.sleep(0.5)
        t = red.post("/api/tournaments", {"name": "Тестовый кубок", "wins_needed": 2, "difficulty": "easy", "minutes": 5}).json()
        blue.post(f"/api/tournaments/{t['id']}/join")
        t = red.post(f"/api/tournaments/{t['id']}/start").json()
        check(t["status"] == "running" and len(t["matches"]) == 1, "tournament bracket built")
        m = t["matches"][0]
        reds = []
        for game in range(8):
            r = red.post(f"/api/tournaments/{t['id']}/matches/{m['id']}/play")
            check(r.status_code == 200, f"series game {game + 1} started")
            j = r.json()
            if j["token"]:
                red.set(j["token"], j["user"])
            for p, w in ((blue, wb), (red, wr)):
                end = time.time() + 2
                while time.time() < end:
                    try:
                        msg = json.loads(await asyncio.wait_for(w.recv(), timeout=end - time.time()))
                    except asyncio.TimeoutError:
                        break
                    if msg["type"] == "token":
                        p.set(msg["token"], msg["user"])
            cur = red.get("/api/game/current").json()
            reds.append(cur["session"]["red_user_id"])
            attacker = red if cur["my_side"] == "red" else blue
            for cat, f in grab_flags(attacker):
                attacker.post("/api/red/findings", {"node": "web-01", "category": cat, "evidence": f})
            red.post("/api/game/current/stop")
            await asyncio.sleep(1.5)
            t = red.get(f"/api/tournaments/{t['id']}").json()
            m = t["matches"][0]
            if t["status"] == "finished":
                break
        check(len(set(reds[:2])) == 2, "sides are swapped between the games of a series")
        check(t["status"] == "finished" and t["winner"], f"series to 2 wins decided, champion: {t['winner']}")


if __name__ == "__main__":
    main()
