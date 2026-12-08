"""Check of the DLP policy module (WorldSkills «Корпоративная защита от внутренних угроз ИБ», module D).

usage: python terminal/dlp_playthrough.py http://localhost:8380
"""
import sys

import httpx

c = httpx.Client(base_url=sys.argv[1].rstrip("/"), timeout=30)
ok = fail = 0


def check(name, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1; print("  ok  ", name)
    else:
        fail += 1; print("  FAIL", name, extra)


PER = {"mail_domain": "nordwave.lab", "trusted_name": "Доверенные домены",
       "trusted": ["logistics-partner.example", "nordwave-cloud.example"], "excluded": ["a.voronov@nordwave.lab"]}
GOOD = [
    {"name": "Политика 2", "task": 2, "channels": ["email", "im"], "dest": "outside", "regex": r"паспорт\D{0,15}\d{2}\s?\d{2}\s?\d{6}",
     "verdict": "block", "level": "high", "tag": "Политика 2"},
    {"name": "Политика 3", "task": 3, "channels": ["email", "im", "web"], "dest": "outside",
     "regex": r"н[оo]рдв[еe]йв[\s-]?т[еe]нд[еe]р|[tт][еe]nd[еe]r\s?2026", "verdict": "allow", "level": "low", "tag": "Политика 3"},
    {"name": "Политика 4", "task": 4, "channels": ["email"], "dest": "outside_untrusted", "senders": {"type": "dept", "value": "Бухгалтерия"},
     "file_ext": "xlsx,xls", "verdict": "block", "level": "medium", "tag": "Политика 4"},
    {"name": "Политика 5", "task": 5, "channels": ["email", "web", "im", "usb"], "dest": "outside", "senders": {"type": "group", "value": "Подозрительные"},
     "file_ext": "zip,rar,7z", "verdict": "block", "level": "high", "tag": "Политика 5"},
    {"name": "Политика 6", "task": 6, "channels": ["print"], "exclude_dept": "Руководство", "terms": ["коммерческая тайна"],
     "verdict": "allow", "level": "high", "tag": "Политика 6"},
    {"name": "Политика 7", "task": 7, "channels": ["usb"], "senders": {"type": "dept", "value": "HR"}, "regex": r"\d{3}-\d{3}-\d{3} \d{2}",
     "verdict": "block", "level": "high", "tag": "Политика 7"},
    {"name": "Политика 8", "task": 8, "channels": ["web"], "dest": "sites", "sites": "hh.example, superjob.example",
     "verdict": "allow", "level": "low", "tag": "Поиск работы"},
]

info = c.get("/dlp/info").json()
check("8 tasks, 20 points", len(info["tasks"]) == 8 and sum(t["pts"] for t in info["tasks"]) == 20)
c.post("/dlp/start")
check("bad regex rejected", c.put("/dlp/policies", json={"policies": [{**GOOD[0], "regex": "(["}]}).status_code == 400)
check("unknown person in group rejected", c.put("/dlp/groups", json={"groups": {"Подозрительные": ["nobody"]}}).status_code == 400)
r = c.post("/dlp/submit").json()
check("empty module scores 0", r["result"]["total"] == 0, r["result"]["total"])
check("submit twice rejected", c.post("/dlp/submit").status_code == 400)

# perfect solution
c.post("/dlp/start")
c.put("/dlp/perimeter", json=PER)
c.put("/dlp/groups", json={"groups": {"Подозрительные": ["s.orlov", "r.gusev"]}})
c.put("/dlp/policies", json={"policies": GOOD})
p = c.post("/dlp/practice").json()["practice"]["events"]
check("practice run shows events and fired policies", len(p) > 50 and any(e["fired"] for e in p))
check("practice hides the answer key", all("truth" not in e and "note" not in e for e in p))
R = c.post("/dlp/submit").json()["result"]
check("correct solution = 20/20", R["total"] == 20, [(x["n"], x["got"], x["detail"]) for x in R["rows"] if x["got"] < x["pts"]])

# typical mistakes
def run(per=PER, groups={"Подозрительные": ["s.orlov", "r.gusev"]}, pols=GOOD):
    c.post("/dlp/start"); c.put("/dlp/perimeter", json=per); c.put("/dlp/groups", json={"groups": groups}); c.put("/dlp/policies", json={"policies": pols})
    return {x["n"]: x for x in c.post("/dlp/submit").json()["result"]["rows"]}

r = run(per={**PER, "excluded": []})
check("CEO mail not excluded: task 1 fails and causes FPs", r[1]["got"] == 0 and r[2]["got"] < 3 and r[3]["got"] < 3)
naive = [dict(GOOD[1], regex="", terms=["Нордвейв-Тендер", "Tender2026"])] + [g for g in GOOD if g["task"] != 3]
r = run(pols=naive)
check("literal words miss mixed-script variants", 0 < r[3]["got"] < 3, r[3])
broad = [dict(GOOD[1], regex="", terms=["тендер", "tender"])] + [g for g in GOOD if g["task"] != 3]
r = run(pols=broad)
check("too broad words -> false positives", r[3]["got"] < 3 and "ложных" in r[3]["detail"], r[3])
r = run(pols=[dict(GOOD[0], regex=r"\d{2}\s?\d{2}\s?\d{6}")] + GOOD[1:])
check("passport regex without context hits ИНН (FP)", r[2]["got"] < 3 and "ложных" in r[2]["detail"], r[2])
r = run(pols=[dict(GOOD[0], level="medium")] + GOOD[1:])
check("wrong level = no points for the task", r[2]["got"] == 0, r[2])
r = run(pols=[dict(GOOD[2], dest="outside")] + [g for g in GOOD if g["task"] != 4])
check("ignoring trusted domains -> FP", r[4]["got"] < 3, r[4])
r = run(groups={})
check("group missing halves task 5", r[5]["got"] < 3, r[5])
r = run(pols=[dict(GOOD[4], exclude_dept="")] + [g for g in GOOD if g["task"] != 6])
check("print policy without exclusion -> FP on management", r[6]["got"] < 2, r[6])
check("page served", "dlp" in c.get("/dlp-module").text.lower())
print(f"\n{ok} ok, {fail} failed")
sys.exit(1 if fail else 0)
