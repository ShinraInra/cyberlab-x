"""End-to-end check of Red vs Blue against running hospital + terminal services.

usage: python terminal/redblue_playthrough.py http://localhost:8380 http://127.0.0.1:8370 <FLAG_SEED>
"""
import hashlib
import sys

import httpx

T, H, SEED = sys.argv[1].rstrip("/"), sys.argv[2].rstrip("/"), sys.argv[3]
c = httpx.Client(base_url=T, timeout=40)
h = httpx.Client(base_url=H, timeout=20, headers={"X-Forwarded-For": "10.66.0.40"})
ok = fail = 0


def check(name, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1; print("  ok  ", name)
    else:
        fail += 1; print("  FAIL", name, extra)


def flag(k):
    return "CLX{" + hashlib.sha256(f"{SEED}:{k}".encode()).hexdigest()[:16] + "}"


def as_(pin):
    return {"X-Team-Pin": pin}


check("state before start", c.get("/rb/state").json() == {"active": False})
check("bad duration rejected", c.post("/rb/start", json={"minutes": 7}).status_code == 400)
r = c.post("/rb/start", json={"minutes": 45}).json()
R, B = r["pins"]["red"], r["pins"]["blue"]
check("two different PINs", R != B and len(R) == 6)
check("join red", c.post("/rb/join", headers=as_(R)).json().get("team") == "red")
check("join blue", c.post("/rb/join", headers=as_(B)).json().get("team") == "blue")
check("wrong PIN rejected", c.post("/rb/join", headers=as_("999999" if R != "999999" else "111111")).status_code == 403)
check("all open at start", all(not v["captured"] and not v["closed"] for v in c.get("/rb/state").json()["vulns"]))
check("spectator sees no reports", c.get("/rb/state").json()["reports"] is None)

# roles are enforced
check("blue cannot submit flags", c.post("/rb/red/flag", headers=as_(B), json={"flag": flag("web-sqli")}).status_code == 403)
check("red cannot read blue logs", c.get("/rb/blue/logs", headers=as_(R)).status_code == 403)
check("red cannot harden", c.put("/rb/blue/hardening", headers=as_(R), json={"sqli_parameterized": True}).status_code == 403)

# red attacks for real (SQLi) and gets the flag
body = h.get("/api/search", params={"q": "zzz' UNION SELECT 1,(SELECT value FROM config WHERE name='vault_secret'),3-- -"}).text
check("SQLi works on open target", flag("web-sqli") in body)
check("fake flag rejected", c.post("/rb/red/flag", headers=as_(R), json={"flag": "CLX{0000000000000000}"}).json()["ok"] is False)
r = c.post("/rb/red/flag", headers=as_(R), json={"flag": flag("web-sqli")}).json()
check("real flag accepted +10", r["ok"] and r["score"]["red"] == 10, r)
check("duplicate flag not counted", c.post("/rb/red/flag", headers=as_(R), json={"flag": flag("web-sqli")}).json()["ok"] is False)

# blue: blind patching is refused
check("blind patch refused", c.put("/rb/blue/hardening", headers=as_(B), json={"download_sandboxed": True}).status_code == 400)

# blue sees the attack in the log and reports it
logs = c.get("/rb/blue/logs", headers=as_(B)).json()["lines"]
check("blue sees SQLi request in log", any("/api/search" in ln and "10.66.0.40" in ln for ln in logs))
r = c.post("/rb/blue/report", headers=as_(B), json={"vuln": "traversal", "ip": "10.66.0.40"}).json()
check("false report penalised", r["ok"] is False)
r = c.post("/rb/blue/report", headers=as_(B), json={"vuln": "sqli", "ip": "10.66.0.40"}).json()
check("true report accepted", r["ok"] is True and r["score"]["blue"] == 2, r.get("score"))   # 4 - 2
r = c.put("/rb/blue/hardening", headers=as_(B), json={"sqli_parameterized": True})
check("patch after proof allowed", r.status_code == 200, r.text)
s = c.get("/rb/state").json()
v = {x["key"]: x for x in s["vulns"]}
check("SQLi closed (re-attack) after capture", v["sqli"]["closed"] and v["sqli"]["captured"])
check("late close = +3", s["score"]["blue"] == 5, s["score"])
check("SQLi now blocked for real", flag("web-sqli") not in h.get("/api/search", params={"q": "zzz' UNION SELECT 1,(SELECT value FROM config WHERE name='vault_secret'),3-- -"}).text)

# red probes traversal, blue is faster and closes before red submits the flag
h.get("/download", params={"file": "../private/flag.txt"})
c.post("/rb/blue/report", headers=as_(B), json={"vuln": "traversal", "ip": "10.66.0.40"})
c.put("/rb/blue/hardening", headers=as_(B), json={"download_sandboxed": True})
s = c.get("/rb/state").json()
check("early close = +8", s["score"]["blue"] == 5 + 4 + 8, s["score"])
check("traversal now blocked", flag("web-traversal") not in h.get("/download", params={"file": "../private/flag.txt"}).text)

# IDOR needs enumeration of several cards
h.get("/api/patients/1001")
check("single card is not proof of IDOR", c.post("/rb/blue/report", headers=as_(B), json={"vuln": "idor", "ip": "10.66.0.40"}).json()["ok"] is False)
h.get("/api/patients/1003")
check("enumeration proves IDOR", c.post("/rb/blue/report", headers=as_(B), json={"vuln": "idor", "ip": "10.66.0.40"}).json()["ok"] is True)

check("referee traffic hidden from blue", not any(" 127.0.0.1 " in ln for ln in c.get("/rb/blue/logs", headers=as_(B)).json()["lines"]))
ev = c.get("/rb/state").json()["events"]
check("feed has red and blue events", any(e["team"] == "red" for e in ev) and any(e["team"] == "blue" for e in ev))
check("spectator cannot stop the match", c.post("/rb/finish").status_code == 403)
r = c.post("/rb/finish", headers=as_(R)).json()
check("match over with winner", r["over"] and r["winner"] in ("red", "blue", "draw"))
check("no flags after end", c.post("/rb/red/flag", headers=as_(R), json={"flag": flag("web-idor")}).status_code == 400)
check("page served with nav", "cxnav" in c.get("/redblue").text and "Red vs Blue" in c.get("/").text)
print(f"\n{ok} ok, {fail} failed")
sys.exit(1 if fail else 0)
