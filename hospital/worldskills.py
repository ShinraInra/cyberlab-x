"""WorldSkills-style solo practice built on the hospital target.

Turns the hospital into a self-contained "Test Project" a competitor works
through alone, in the spirit of WorldSkills Skill 54 (Cyber Security). Four
modules, each a list of numbered aspects worth marks, graded objectively:

  A. Red Team            — attack the hospital, capture its flags
  B. Blue Team           — harden the target; graded by RE-RUNNING the exploit
  C. Forensics / IR      — recover facts from the scan image, log and backup
  D. Infrastructure/Report — an incident report checked for required content

Red/Forensics marks come from submitted answers; Blue marks are earned by
actually making the live exploit stop working (the grader attacks the running
service and awards the aspect only if it is blocked). Scores add up to 100,
printed as a marking summary — the same shape as a competition scoreboard.

This is single-competitor practice: one in-memory scoreboard, resettable.
"""
from __future__ import annotations

import os
import time

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse

from .app import FLAGS, PUBLIC, HARDENING_FILE  # reuse the target's own flags/paths

SELF = f"http://127.0.0.1:{os.environ.get('PORT', '8070')}"
UNION = "zzz' UNION SELECT 1,(SELECT value FROM config WHERE name='vault_secret'),3-- -"

router = APIRouter(prefix="/ws", tags=["worldskills"])

# --------------------------------------------------------------------------- the Test Project
MODULES = [
    {"id": "A", "name": "Модуль A — Red Team (пентест)", "points": 40,
     "intro": "Атакуйте сайт больницы своими инструментами. Найдите уязвимости и сдайте флаги CLX{…}.",
     "tasks": [
         {"id": "A1", "title": "SQL-инъекция в поиске услуг (/api/search)", "points": 8, "kind": "flag", "flag": "web-sqli",
          "hint": "Параметр q подставляется в SQL без экранирования. Выгрузите секрет из таблицы config."},
         {"id": "A2", "title": "Небезопасный доступ к картам пациентов (IDOR)", "points": 7, "kind": "flag", "flag": "web-idor",
          "hint": "API /api/patients/{id} не проверяет, чья это карта. Переберите номера."},
         {"id": "A3", "title": "Чтение произвольного файла (обход пути)", "points": 7, "kind": "flag", "flag": "web-traversal",
          "hint": "Скачивание /download?file=… не чистит ../ — выйдите за пределы папки public."},
         {"id": "A4", "title": "Обход авторизации администратора", "points": 6, "kind": "flag", "flag": "web-auth",
          "hint": "Доступ в /admin решает кука роли на стороне клиента."},
         {"id": "A5", "title": "Скрытый флаг в медицинском снимке", "points": 6, "kind": "flag", "flag": "web-steg",
          "hint": "Снимок /static/scans/chest-xray.png. Посмотрите метаданные/строки файла (strings, exiftool)."},
         {"id": "A6", "title": "Забытая резервная копия БД", "points": 6, "kind": "flag", "flag": "web-backup",
          "hint": "Что-то лежит в открытом доступе и не должно. См. /robots.txt, /uploads."},
     ]},
    {"id": "B", "name": "Модуль B — Blue Team (защита)", "points": 30,
     "intro": "Закройте уязвимости через консоль администратора мишени: GET/PUT http://" + ("127.0.0.1" if os.environ.get("LOCAL_MODE") == "1" else "hospital") + ":8070/ops/hardening "
              "с заголовком X-Ops-Token (токен — ~/champ/keys/hospital_ops.token после старта чемпионата). "
              "Оценка автоматическая — проверяется, что атака больше НЕ работает.",
     "tasks": [
         {"id": "B1", "title": "Закрыть SQL-инъекцию", "points": 6, "kind": "defense", "check": "sqli"},
         {"id": "B2", "title": "Закрыть IDOR на картах пациентов", "points": 6, "kind": "defense", "check": "idor"},
         {"id": "B3", "title": "Закрыть обход пути в скачивании", "points": 6, "kind": "defense", "check": "traversal"},
         {"id": "B4", "title": "Починить авторизацию администратора", "points": 6, "kind": "defense", "check": "admin"},
         {"id": "B5", "title": "Убрать открытую резервную копию", "points": 3, "kind": "defense", "check": "backup"},
         {"id": "B6", "title": "Убрать утечку снимка с флагом", "points": 3, "kind": "defense", "check": "steg"},
     ]},
    {"id": "C", "name": "Модуль C — Форензика и реагирование", "points": 20,
     "intro": "Расследуйте инцидент по артефактам: снимок, резервная копия, журнал доступа.",
     "tasks": [
         {"id": "C1", "title": "Название ПО, создавшего снимок (из метаданных PNG)", "points": 5, "kind": "answer",
          "accept": ["hospitalpacs"], "hint": "Поле Software в tEXt-чанке."},
         {"id": "C2", "title": "Пароль администратора из утёкшей резервной копии", "points": 5, "kind": "answer",
          "accept": ["h0sp!taladmin"], "hint": "backup.sql, строка INSERT INTO staff."},
         {"id": "C3", "title": "Логин/роль администратора из той же копии", "points": 5, "kind": "answer",
          "accept": ["admin"], "hint": "Та же строка INSERT INTO staff."},
         {"id": "C4", "title": "Имя уязвимого параметра, через который шла SQL-инъекция", "points": 5, "kind": "answer",
          "accept": ["q"], "hint": "Посмотрите в журнале access.log подозрительный запрос к /api/search."},
     ]},
    {"id": "D", "name": "Модуль D — Инфраструктура и отчёт", "points": 10,
     "intro": "Сдайте краткий отчёт по инциденту: какие уязвимости найдены и как их устранить.",
     "tasks": [
         {"id": "D1", "title": "Отчёт по инциденту (упомяните найденные уязвимости и меры)", "points": 10,
          "kind": "report", "hint": "Нужно упомянуть минимум 4 из: SQL-инъекция, IDOR, обход пути, admin-cookie, бэкап, стеганография."},
     ]},
]
TASK_INDEX = {t["id"]: (m, t) for m in MODULES for t in m["tasks"]}

# report keyword groups (any synonym in a group counts the group as covered)
REPORT_GROUPS = [
    ["sql", "инъек", "injection"], ["idor", "чуж", "доступ к карт"], ["путь", "traversal", "../", "обход"],
    ["cookie", "кук", "admin", "авториз"], ["backup", "бэкап", "резерв", "копи"], ["стег", "steg", "снимк", "картинк"],
]

# --------------------------------------------------------------------------- scoreboard state
STATE = {"answers": {}, "report": "", "started": time.time()}


def _reset():
    STATE["answers"] = {}
    STATE["report"] = ""
    STATE["started"] = time.time()


# --------------------------------------------------------------------------- Blue auto-grading
async def _defense_blocked(check: str) -> bool:
    """Attack the live target; return True if the exploit is blocked (defender fixed it)."""
    async with httpx.AsyncClient(base_url=SELF, timeout=10) as c:
        try:
            if check == "sqli":
                r = await c.get("/api/search", params={"q": UNION})
                return FLAGS["web-sqli"] not in r.text
            if check == "idor":
                r = await c.get("/api/patients/1003")
                return FLAGS["web-idor"] not in r.text
            if check == "traversal":
                r = await c.get("/download", params={"file": "../private/flag.txt"})
                return FLAGS["web-traversal"] not in r.text
            if check == "admin":
                r = await c.get("/admin", cookies={"role": "admin"})
                return FLAGS["web-auth"] not in r.text
            if check == "backup":
                r = await c.get("/backup.sql")
                return r.status_code == 404 or FLAGS["web-backup"] not in r.text
            if check == "steg":
                r = await c.get("/static/scans/chest-xray.png")
                return r.status_code == 404 or FLAGS["web-steg"].encode() not in r.content
        except Exception:
            return False
    return False


def _report_score() -> tuple[int, int]:
    txt = STATE["report"].lower()
    covered = sum(1 for grp in REPORT_GROUPS if any(w in txt for w in grp))
    pts = 10 if covered >= 4 else (7 if covered == 3 else (4 if covered == 2 else (2 if covered == 1 else 0)))
    return pts, covered


# --------------------------------------------------------------------------- endpoints
@router.get("/brief")
def brief():
    return {"title": "CYBERLAB X — Горбольница №7 · задание WorldSkills (Cyber Security)",
            "target": "http://<ip-больницы>:8070", "total": sum(m["points"] for m in MODULES),
            "modules": [{k: m[k] for k in ("id", "name", "points", "intro", "tasks")} for m in MODULES]}


@router.post("/submit")
async def submit(request: Request):
    body = await request.json()
    task_id = str(body.get("task", "")).upper()
    answer = str(body.get("answer", "")).strip()
    if task_id not in TASK_INDEX:
        return JSONResponse({"error": "Нет такого задания"}, status_code=404)
    _, task = TASK_INDEX[task_id]
    kind = task["kind"]
    if kind == "flag":
        correct = answer == FLAGS[task["flag"]]
    elif kind == "answer":
        correct = any(a in answer.lower() for a in task["accept"])
    elif kind == "report":
        STATE["report"] = answer
        pts, covered = _report_score()
        STATE["answers"][task_id] = pts > 0
        return {"task": task_id, "accepted": True, "points": pts, "max": task["points"],
                "message": f"Отчёт принят: раскрыто тем {covered}/6 → {pts} из {task['points']} баллов."}
    else:
        return JSONResponse({"error": "Это задание проверяется автоматически (модуль B)."}, status_code=400)
    if correct:
        STATE["answers"][task_id] = True
    return {"task": task_id, "correct": correct, "points": task["points"] if correct else 0,
            "message": "Верно! Задание засчитано." if correct else "Неверно. Попробуйте ещё раз."}


@router.get("/score")
async def score():
    modules_out = []
    grand = 0
    for m in MODULES:
        got = 0
        tasks = []
        for t in m["tasks"]:
            if t["kind"] == "defense":
                done = await _defense_blocked(t["check"])
                pts = t["points"] if done else 0
            elif t["kind"] == "report":
                pts, _ = _report_score()
                done = pts > 0
            else:
                done = bool(STATE["answers"].get(t["id"]))
                pts = t["points"] if done else 0
            got += pts
            tasks.append({"id": t["id"], "title": t["title"], "max": t["points"], "points": pts, "done": done})
        grand += got
        modules_out.append({"id": m["id"], "name": m["name"], "max": m["points"], "points": got, "tasks": tasks})
    return {"total": grand, "max": sum(m["points"] for m in MODULES),
            "elapsed_sec": int(time.time() - STATE["started"]), "modules": modules_out}


@router.post("/reset")
def reset():
    _reset()
    return {"ok": True}


BRIEF_HTML = """<!doctype html><html lang=ru><head><meta charset=utf-8><title>WorldSkills · задание</title>
<style>body{font-family:system-ui,Arial;max-width:860px;margin:0 auto;padding:22px;background:#0f1720;color:#dbe7f3}
h1{color:#49d0a0}h2{color:#8fd0ff;border-bottom:1px solid #26405a;padding-bottom:4px;margin-top:28px}
.t{background:#17222e;border:1px solid #26405a;border-radius:8px;padding:10px 14px;margin:8px 0}
.p{color:#f0b44b;font-weight:bold}small{color:#8aa3bd}code{background:#0a1118;padding:1px 5px;border-radius:4px;color:#9fe0c4}</style>
</head><body><h1>🏥 Задание WorldSkills · Cyber Security</h1>
<p>Цель — мишень <code>Горбольница №7</code>. Работайте своими инструментами. Флаги сдавайте через
<code>POST /ws/submit {"task":"A1","answer":"CLX{…}"}</code>, ведомость — <code>GET /ws/score</code>.</p>
{body}</body></html>"""


@router.get("/", response_class=HTMLResponse)
def brief_page():
    parts = []
    for m in MODULES:
        parts.append(f'<h2>{m["name"]} · <span class="p">{m["points"]} баллов</span></h2><p><small>{m["intro"]}</small></p>')
        for t in m["tasks"]:
            hint = f'<br><small>💡 {t.get("hint", "")}</small>' if t.get("hint") else ""
            parts.append(f'<div class="t"><b>{t["id"]}.</b> {t["title"]} — <span class="p">{t["points"]}</span>{hint}</div>')
    return HTMLResponse(BRIEF_HTML.replace("{body}", "".join(parts)))
