"""SOC Investigation end-to-end: plays Operation Blackout on every level several ways.

  python investigate_playthrough.py <normal-server> <home-normal> <fast-server> <home-fast>
normal server: INV_TIME_SCALE=1 ; fast server: INV_TIME_SCALE=600 (1 real second = 10 game minutes)
The test reads the hidden ground truth from case.json (the player's API never exposes it).
"""
import json
import sys
import time
from pathlib import Path

import httpx

N, HN, FAST, HF = sys.argv[1:5]
passed = failed = 0


def check(name, cond, extra=""):
    global passed, failed
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  [{extra}]"))
    passed, failed = passed + bool(cond), failed + (not cond)


def truth(home):
    return json.loads((Path(home) / ".investigations" / "case.json").read_text())


def post(base, p, b=None):
    r = httpx.post(base + "/inv" + p, json=b or {}, timeout=30)
    return r.json()


def true_assets(c):
    hosts = {"WS-FIN-03", "WS-HR-01", "WS-MKT-02", "IT-ADM-01", "FS-02", "DB-01", "APP-ERP-01", "MAIL-01", "DC-01", "BACKUP-01", "SCAN-01"}
    accs = {"k.morozova", "a.petrov", "m.ivanova", "o.belova", "d.sokolov", "svc_backup", "svc_erp", "administrator"}
    out = set()
    for e in c["events"]:
        if e["_stage"]:
            if e["host"] in hosts: out.add(e["host"])
            if e["user"] in accs: out.add(e["user"])
    out -= {"MAIL-01", "DC-01"}
    if not c["erp_stopped"]:
        out -= {"DB-01", "APP-ERP-01"}
    return sorted(out)


def perfect(base, home, lvl):
    pub = post(base, "/start", {"mission": "blackout", "level": lvl})
    c = truth(home)
    stages = {e["_stage"] for e in c["events"] if e["_stage"]}
    check(f"[{lvl}] API hides ground truth", all("_stage" not in e and "_decoy" not in e for e in pub["events"]))
    for e in c["events"]:
        if e["_stage"]:
            r = post(base, "/evidence", {"id": e["id"], "stage": e["_stage"], "tech": "", "note": "test"})
            assert "error" not in r, r
        if e["_decoy"]:
            post(base, "/fp", {"id": e["id"]})
    post(base, "/meta", {"severity": "critical" if "PR" in stages else "high"})
    acts = [("triage", "WS-FIN-03"), ("isolate", "WS-FIN-03"), ("block", "203.0.113.88"), ("block", "cdn-telemetry-sync.example"),
            ("reset", "k.morozova")]
    if "PR" in stages:
        acts += [("disable", "svc_backup"), ("revoke_admin", "svc_backup")]
    if "LM" in stages:
        acts += [("triage", "FS-02")]
    acts += [("reimage", "WS-FIN-03")]
    if "IM" in stages:
        acts += [("restore_erp", "")]
    acts += [("validate", "")]
    for t, g in acts:
        r = post(base, "/action", {"type": t, "target": g})
        assert "error" not in r, (t, g, r)
    check(f"[{lvl}] validate reports all recovery checks OK", "НЕТ" not in r["message"], r["message"])
    check(f"[{lvl}] no business service down after correct response", all(v == "OK" for v in r["services"].values()), r["services"])
    first = min((e for e in c["events"] if e["_stage"] == "IA"), key=lambda e: e["ts"])["id"]
    recs = ["macro", "mail", "egress"] + (["svcda", "secrets"] if "PR" in stages else []) + \
           (["ntp"] if pub["skew_task"] else []) + (["segm"] if "LM" in stages else []) + (["edr"] if lvl == "expert" else [])
    rep = {"initial": first, "assets": true_assets(c), "root_cause": "phish_priv" if "PR" in stages else "phish",
           "time_corrections": "FS-02 +432 с" if pub["skew_task"] else "", "recs": recs,
           "summary": "Фишинговое письмо с макросом привело к выполнению PowerShell на WS-FIN-03, установлению C2-канала, "
                      "сбору финансовых данных в архив и выводу 1.84 GB на внешний адрес. Доступ противника отрезан, сервисы восстановлены.",
           "impact": "Утечка финансовых отчётов и ведомостей.", "uncertainties": "Точный состав архива не установлен без анализа самого архива."}
    r = post(base, "/submit", rep)
    R = r["result"]
    check(f"[{lvl}] perfect investigation scores >= 95", R["score"] >= 95, f"{R['score']} {R['parts']} {R['feedback']}")
    check(f"[{lvl}] every stage marked found in debrief", all(s["found"] for s in R["stages_truth"]))
    check(f"[{lvl}] MITRE mapping present for each stage", all(s["mitre"]["id"].startswith("T") for s in R["stages_truth"]))
    rp = R["report"]
    check(f"[{lvl}] report has all required sections", all(k in rp for k in (
        "Краткое резюме", "Описание инцидента", "Первичное обнаружение", "Хронология событий", "Затронутые активы",
        "Собранные улики", "Оценка корневой причины", "Влияние на бизнес", "Меры сдерживания", "Меры восстановления",
        "Рекомендации", "Остающиеся неопределённости")))
    if pub["skew_task"]:
        check(f"[{lvl}] report timeline applies FS-02 clock correction", any("скорректировано" in x for x in rp["Хронология событий"]))
    if lvl == "expert":
        check(f"[{lvl}] report records EDR telemetry gap as uncertainty", any("02:05" in x for x in rp["Остающиеся неопределённости"]))
    r2 = post(base, "/action", {"type": "isolate", "target": "DC-01"})
    check(f"[{lvl}] actions locked after submit", "error" in r2)
    return len(c["events"]), stages


def sloppy(base, home, lvl):
    post(base, "/start", {"mission": "blackout", "level": lvl})
    c = truth(home)
    decoys = [e for e in c["events"] if e["_decoy"]]
    real = [e for e in c["events"] if e["_stage"]]
    for e in decoys:   # treat false alarms as evidence
        post(base, "/evidence", {"id": e["id"], "stage": "EF"})
    for e in real[:3]:  # dismiss real attack events
        post(base, "/fp", {"id": e["id"]})
    post(base, "/action", {"type": "isolate", "target": "DC-01"})
    r = post(base, "/action", {"type": "reimage", "target": "WS-FIN-03"})
    check(f"[{lvl}] reimage before triage warns evidence lost", "улики" in r["message"])
    check(f"[{lvl}] isolating DC-01 takes down authentication", r["services"]["Авторизация"] == "DOWN")
    time.sleep(1.2)
    r = post(base, "/action", {"type": "triage", "target": "WS-FIN-03"})
    check(f"[{lvl}] triage after reimage finds nothing", "уничтожены" in r["message"])
    check(f"[{lvl}] downtime accrues business impact", r["impact_rub"] > 0, r["impact_rub"])
    R = post(base, "/submit", {"initial": decoys[0]["id"], "assets": ["DC-01", "SCAN-01"], "root_cause": "scanner",
                               "recs": ["scanoff", "av"], "summary": "сканер", "uncertainties": ""})["result"]
    fb = " ".join(R["feedback"])
    check(f"[{lvl}] sloppy investigation scores < 35", R["score"] < 35, R["score"])
    check(f"[{lvl}] feedback: wrong isolation", "Изолирован DC-01" in fb)
    check(f"[{lvl}] feedback: evidence destroyed", "уничтожены" in fb)
    check(f"[{lvl}] feedback: real events dismissed as FP", "помечены как ложные" in fb)
    check(f"[{lvl}] feedback: wrong root cause & initial event", "Корневая причина" in fb and "первичное событие" in fb)
    rp = R["report"]
    check(f"[{lvl}] report flags claims without supporting evidence", any("не подкреплена" in x for x in rp["Остающиеся неопределённости"]))
    check(f"[{lvl}] report invents no timeline beyond player evidence",
          len(rp["Хронология событий"]) == len(decoys))


def empty_report(base, home):
    post(base, "/start", {"mission": "blackout", "level": "beginner"})
    R = post(base, "/submit", {})["result"]
    rp = R["report"]
    check("empty submission: no invented timeline", rp["Хронология событий"] == ["(улики не собраны)"])
    check("empty submission: every stage listed as unconfirmed", sum("не подтверждена" in x for x in rp["Остающиеся неопределённости"]) == 4)
    check("empty submission: doing nothing earns 0", R["score"] == 0, R["score"])


def spam(base, home):
    post(base, "/start", {"mission": "blackout", "level": "intermediate"})
    c = truth(home)
    for e in c["events"]:
        post(base, "/evidence", {"id": e["id"], "stage": "IA"})
    R = post(base, "/submit", {})["result"]
    check("anti-spam: adding every event to the chain earns ~0 detection", R["parts"]["Точность обнаружения"][0] < 2, R["parts"])
    check("anti-spam: wrong stage labels do not count as detected", sum(s["found"] for s in R["stages_truth"]) == 1)


def restore_order(base, home):
    post(base, "/start", {"mission": "blackout", "level": "advanced"})
    r = post(base, "/action", {"type": "restore_erp", "target": ""})
    check("[advanced] ERP restore fails while svc_backup still active", "снова остановлена" in r["message"])
    check("[advanced] ERP still down", r["services"]["ERP"] == "DOWN")
    post(base, "/action", {"type": "disable", "target": "svc_backup"})
    r = post(base, "/action", {"type": "restore_erp", "target": ""})
    check("[advanced] ERP restore works after access cut", r["services"]["ERP"] == "OK", r["message"])
    r = post(base, "/action", {"type": "isolate", "target": "storage.nordwave-cloud.example"})
    check("unknown host rejected", "error" in r)


# ------------------------------------------------------------------ run
sizes = {}
for lvl in ["beginner", "intermediate", "advanced", "expert"]:
    n, st = perfect(N, HN, lvl)
    sizes[lvl] = (n, st)
    sloppy(N, HN, lvl)
check("difficulty: data volume grows with level", sizes["beginner"][0] < sizes["intermediate"][0] < sizes["advanced"][0] < sizes["expert"][0],
      {k: v[0] for k, v in sizes.items()})
check("difficulty: stages 4/6/9/9", [len(sizes[l][1]) for l in ["beginner", "intermediate", "advanced", "expert"]] == [4, 6, 9, 9])
empty_report(N, HN)
spam(N, HN)
restore_order(N, HN)

# determinism / replay
post(N, "/start", {"mission": "blackout", "level": "intermediate"}); a = [e["id"] for e in truth(HN)["events"]]
post(N, "/start", {"mission": "blackout", "level": "intermediate"}); b = [e["id"] for e in truth(HN)["events"]]
check("replay: same level produces identical dataset", a == b)
m = httpx.get(N + "/inv/missions").json()
check("history persisted and best scores shown", len(m["history"]) >= 9 and all(l["best"] is not None for l in m["missions"][0]["levels"]))
check("raw logs exported for terminal grep", (Path(HN) / "cases/blackout/edr.log").exists() and
      "powershell" in (Path(HN) / "cases/blackout/edr.log").read_text())

# escalation (accelerated clock): do nothing -> exfil second wave and wipe
post(FAST, "/start", {"mission": "blackout", "level": "intermediate"})
time.sleep(3.5)   # ~35 game minutes > 2 * esc(15)
c = httpx.get(FAST + "/inv/case").json()
check("escalation: delay adds new attack events", sum(1 for e in c["events"] if e["details"].get("escalation")) == 2)
check("escalation: logged for the player", len(c["log"]) == 2)
R = post(FAST, "/submit", {})["result"]
check("escalation: penalised in feedback", any("эскалац" in f for f in R["feedback"]))

# fast containment prevents escalation
post(FAST, "/start", {"mission": "blackout", "level": "intermediate"})
for t, g in [("isolate", "WS-FIN-03"), ("block", "203.0.113.88"), ("reset", "k.morozova")]:
    post(FAST, "/action", {"type": t, "target": g})
time.sleep(3.5)
c = httpx.get(FAST + "/inv/case").json()
check("containment in time: no escalation", not c["log"], c["log"])

# expert time limit
post(FAST, "/start", {"mission": "blackout", "level": "expert"})
time.sleep(3.3)   # 33 game minutes > 30 limit
c = httpx.get(FAST + "/inv/case").json()
check("expert: time limit ends investigation", c["result"] is not None and c["result"]["timeout"])
check("expert: timeout noted in feedback", c["result"] and "истекло" in c["result"]["feedback"][0])

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
