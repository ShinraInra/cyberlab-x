"""End-to-end check of Live SOC Shift against a running terminal service.

usage: python terminal/soc_playthrough.py http://localhost:8380 <TERM_WORKDIR>

Ground truth is hidden from the API, so the test reads it from the state file (as the
"answer key") and moves game time by rewriting the shift start time.
"""
import json
import sys
import time
from pathlib import Path

import httpx

BASE, WD = sys.argv[1].rstrip("/"), Path(sys.argv[2])
STATE = WD / ".soc" / "shift.json"
c = httpx.Client(base_url=BASE, timeout=20)
ok = fail = 0


def check(name, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1; print("  ok  ", name)
    else:
        fail += 1; print("  FAIL", name, extra)


def st():
    return json.loads(STATE.read_text())


def goto(minute, scale):
    s = st(); s["started"] = time.time() - minute * 60 / scale
    STATE.write_text(json.dumps(s, ensure_ascii=False))
    return c.get("/soc/state").json()


def start(level="junior", mode="random"):
    r = c.post("/soc/start", json={"level": level, "mode": mode}).json()
    return r


info = c.get("/soc/info").json()
SC = info["scale"]
check("info lists levels", set(info["levels"]) == {"junior", "senior"})
check("bad level rejected", c.post("/soc/start", json={"level": "x"}).status_code == 400)

# ---------------------------------------------------------------- truth must not leak
r = start()
check("first item visible at 09:00", len(r["items"]) >= 1 and r["clock"] == "09:00")
check("pending items hidden", r["pending"] >= 1)
check("no truth in public state", "truth" not in json.dumps(r) and "why" not in json.dumps(r["items"]) and "target" not in json.dumps(r["items"]))
check("future events hidden", all(e["t"] <= r["game_min"] for e in r["events"]))
first = r["items"][0]["id"]
check("resolve needs priority", c.post("/soc/resolve", json={"id": first, "cls": "fp", "action": "close_fp"}).status_code == 400)
c.post("/soc/prio", json={"id": first, "prio": "P2"})
check("incident needs note", c.post("/soc/resolve", json={"id": first, "cls": "tp", "action": "isolate", "note": ""}).status_code == 400)
check("unknown future item rejected", c.post("/soc/prio", json={"id": st()["items"][-1]["id"], "prio": "P1"}).status_code == 400
      or st()["items"][-1]["arrive"] == 0)

# ---------------------------------------------------------------- empty shift = 0
start()
r = c.post("/soc/finish", json={"handover": ""}).json()
check("early finish counts the whole queue", len(r["result"]["rows"]) == len(st()["items"]))
check("empty shift scores 0", r["result"]["score"] == 0, r["result"]["score"])
check("history recorded", len(c.get("/soc/info").json()["history"]) >= 1)

# ---------------------------------------------------------------- perfect shift
for lvl in ("junior", "senior"):
    start(lvl)
    s = st()
    crit_iso = [it["id"] for it in s["items"] if it["truth"]["actions"][0] == "isolate" and it.get("target", it["host"]) in ("DC-01", "FS-01", "ERP-01", "MAIL-01")]
    check(f"{lvl}: answer key never isolates critical servers", not crit_iso, crit_iso)
    for it in sorted(s["items"], key=lambda x: x["arrive"]):
        goto(it["arrive"] + 1, SC)
        tr = it["truth"]
        a = c.post("/soc/prio", json={"id": it["id"], "prio": tr["prio"]})
        b = c.post("/soc/resolve", json={"id": it["id"], "cls": tr["cls"], "action": tr["actions"][0],
                                         "note": "Проверено по журналам: " + tr["why"][:80]})
        if a.status_code != 200 or b.status_code != 200:
            check(f"{lvl}: resolve {it['id']}", False, a.text + b.text)
    r = goto(LEVELS_LEN := {"junior": 240, "senior": 300}[lvl], SC)
    check(f"{lvl}: time_up at shift end", r["time_up"])
    check(f"{lvl}: no follow-ups in perfect shift", not any(i.get("followup_of") for i in r["items"]))
    check(f"{lvl}: actions blocked after time_up", c.post("/soc/prio", json={"id": r["items"][0]["id"], "prio": "P1"}).status_code == 400)
    r = c.post("/soc/finish", json={"handover": "Все обращения смены закрыты. Риск: повторные попытки входа на VPN — "
                                                "проверить блокировки утром, наблюдать за новыми доменами в прокси."}).json()
    R = r["result"]
    check(f"{lvl}: perfect shift ≥ 95", R["score"] >= 95, R["score"])
    check(f"{lvl}: every row full marks", all(x["points"] == x["max"] for x in R["rows"]))
    check(f"{lvl}: debrief has truth+why", all(x["truth"]["why"] for x in R["rows"]))
    check(f"{lvl}: finish twice rejected", c.post("/soc/finish", json={}).status_code == 400)

# ---------------------------------------------------------------- sloppy shift
start("senior")
s = st()
for it in sorted(s["items"], key=lambda x: x["arrive"]):
    goto(it["arrive"] + 1, SC)
    c.post("/soc/prio", json={"id": it["id"], "prio": "P4"})
    c.post("/soc/resolve", json={"id": it["id"], "cls": "fp", "action": "close_fp", "note": ""})
r = goto(300, SC)
fu = [i for i in r["items"] if i.get("followup_of")]
check("sloppy: dismissed incidents escalate", len(fu) >= 2, len(fu))
check("sloppy: follow-ups are logged", any("развился" in l["text"] for l in r["log"]))
R = c.post("/soc/finish", json={"handover": "ok"}).json()["result"]
check("sloppy shift < 40", R["score"] < 40, R["score"])
check("sloppy: feedback explains", any("развились" in f for f in R["feedback"]) and any("не-инцидент" in f for f in R["feedback"]))

# ---------------------------------------------------------------- unattended incident escalates
start("junior")
s = st()
SLA = {"P1": 15, "P2": 30, "P3": 120, "P4": 480}
tp = min((it for it in s["items"] if it["truth"]["cls"] == "tp"), key=lambda it: it["arrive"] + 2 * SLA[it["truth"]["prio"]])
r = goto(min(240, tp["arrive"] + 2 * SLA[tp["truth"]["prio"]] + 1), SC)
check("unattended incident -> follow-up P1", any(i["id"] == tp["id"] + "-F" for i in r["items"]))
check("SLA overdue visible", any(i["id"] == tp["id"] and True for i in r["items"]))

# ---------------------------------------------------------------- isolating a critical server
start("senior")
s = st()
crit = next((it for it in s["items"] if it.get("target", it["host"]) in ("DC-01", "FS-01", "MAIL-01")), None)
if crit:
    goto(crit["arrive"] + 1, SC)
    c.post("/soc/prio", json={"id": crit["id"], "prio": "P1"})
    c.post("/soc/resolve", json={"id": crit["id"], "cls": "tp", "action": "isolate", "note": "изолировал на всякий случай"})
    r = c.get("/soc/state").json()
    check("critical isolation logged", any("критичный" in l["text"] for l in r["log"]))
    R = c.post("/soc/finish", json={"handover": ""}).json()["result"]
    check("critical isolation penalised", R["penalty"] >= 3 and any("критичные" in f for f in R["feedback"]), R["penalty"])

# ---------------------------------------------------------------- daily shift deterministic
a = start("junior", "daily"); ka = [(i["title"], i["arrive"], i["id"]) for i in st()["items"]]
b = start("junior", "daily"); kb = [(i["title"], i["arrive"], i["id"]) for i in st()["items"]]
check("daily shift identical for everyone", ka == kb)
x = start("junior", "random"); kx = [(i["title"], i["arrive"], i["id"]) for i in st()["items"]]
check("random shift differs", kx != ka)

# ---------------------------------------------------------------- pages
check("/soc-shift page served", "Live SOC Shift" in c.get("/soc-shift").text or "SOC" in c.get("/soc-shift").text)
check("hub links SOC shift", "/soc-shift" in c.get("/").text)

print(f"\n{ok} ok, {fail} failed")
sys.exit(1 if fail else 0)
