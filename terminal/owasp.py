"""OWASP Top 10 CTF — platform side: challenge list, hint-on-demand, flag submission, scoreboard.

The vulnerable endpoints live on the lab hospital site (hospital/ctf.py). The player exploits
them from the in-browser terminal or the browser, then submits the flag CLX{...} here. Flags are
validated through the hospital's token-protected /ctf/checkflag — the platform never holds the
answer key. Hints are nudges, revealed only on request, and cost points. There is a no-hint,
timed «экзамен» variant with a scoreboard, in the spirit of a WorldSkills module: only the tasks
and the flags.
"""
from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

HOME = Path(os.environ.get("TERM_WORKDIR", os.path.expanduser("~")))
DIR = HOME / ".owasp"
STATE = DIR / "state.json"
SCORES = DIR / "scores.json"
HOSPITAL = os.environ.get("HOSPITAL_INTERNAL", "http://hospital:8070").rstrip("/")
OPS_TOKEN = os.environ.get("OPS_TOKEN", "")
TARGET = "127.0.0.1:8070" if os.environ.get("LOCAL_MODE") == "1" else "hospital:8070"
router = APIRouter(prefix="/owasp", tags=["owasp-ctf"])
_lock = threading.Lock()

# id, OWASP, title, points, hint (нужен только намёк), where to start
CH = [
    ("a01", "A01:2021", "Нарушение контроля доступа", 10,
     "Страница отчёта верит тому, что вы сами о себе сообщаете.",
     f"http://{TARGET}/ctf/a01/report"),
    ("a02", "A02:2021", "Криптографические сбои", 15,
     "«Сессия» после входа только выглядит защищённой. Прочитайте её и соберите заново.",
     f"http://{TARGET}/ctf/a02/login → /ctf/a02/vault"),
    ("a03", "A03:2021", "Внедрение (SQL-инъекция)", 15,
     "Поиск сотрудников подставляет ввод в SQL без обработки; в базе есть служебная таблица.",
     f"http://{TARGET}/ctf/a03/staff?q="),
    ("a04", "A04:2021", "Небезопасный дизайн", 20,
     "Код восстановления пароля можно предсказать для чужого аккаунта.",
     f"http://{TARGET}/ctf/a04/reset?user= → /ctf/a04/activate"),
    ("a05", "A05:2021", "Небезопасная конфигурация", 10,
     "В ответе главной страницы остался след служебного режима.",
     f"http://{TARGET}/ctf/a05/"),
    ("a06", "A06:2021", "Уязвимые и устаревшие компоненты", 15,
     "Заголовки ответа выдают старый компонент с давно закрытым служебным путём.",
     f"http://{TARGET}/ctf/a06/"),
    ("a07", "A07:2021", "Ошибки аутентификации", 20,
     "Идентификатор сессии предсказуем — админский рядом с диапазоном пациентов.",
     f"http://{TARGET}/ctf/a07/login → /ctf/a07/account?sid="),
    ("a08", "A08:2021", "Нарушение целостности данных", 20,
     "«Подпись» в запросе обновления считается без секретного ключа.",
     f"POST http://{TARGET}/ctf/a08/update"),
    ("a09", "A09:2021", "Недостатки журналирования", 10,
     "Просмотр журнала отдаёт лишнее — в одной строке попало то, чего там быть не должно.",
     f"http://{TARGET}/ctf/a09/logs"),
    ("a10", "A10:2021", "SSRF (подделка запросов сервера)", 25,
     "«Загрузка логотипа по ссылке» сходит на внутренний адрес лаборатории, если её попросить.",
     f"http://{TARGET}/ctf/a10/fetch?url="),
]
BY = {c[0]: c for c in CH}
TOTAL = sum(c[3] for c in CH)
HINT_COST = 0.4          # a hint costs 40% of the challenge points
WRONG_PENALTY = 2        # exam mode only


def _load():
    try:
        return json.loads(STATE.read_text())
    except Exception:
        return None


def _save(s):
    DIR.mkdir(parents=True, exist_ok=True)
    t = STATE.with_suffix(".tmp"); t.write_text(json.dumps(s, ensure_ascii=False)); t.replace(STATE)


def _scores():
    try:
        return json.loads(SCORES.read_text())
    except Exception:
        return []


def _new(mode):
    return {"mode": mode, "started": time.time(), "solved": {}, "hints": [], "wrong": 0, "finished": None}


def _err(m, code=400):
    return JSONResponse({"error": m}, status_code=code)


def _score(s):
    pts = 0.0
    for cid in s["solved"]:
        p = BY[cid][3]
        pts += p * (1 - HINT_COST) if cid in s["hints"] else p
    pts -= WRONG_PENALTY * s["wrong"] if s["mode"] == "exam" else 0
    return round(max(0, pts), 1)


def _pub(s):
    exam = s["mode"] == "exam"
    return {"mode": s["mode"], "started": s["started"], "finished": s.get("finished"), "total": TOTAL,
            "score": _score(s), "solved": s["solved"], "hints": s["hints"], "wrong": s["wrong"],
            "challenges": [{"id": c[0], "owasp": c[1], "title": c[2], "points": c[3],
                            "start": None if exam and c[0] not in s["solved"] else c[5],
                            "hint": (c[4] if (not exam and c[0] in s["hints"]) else None),
                            "hint_available": not exam} for c in CH]}


@router.get("/state")
def state():
    s = _load()
    return {"active": bool(s), "scoreboard": _scores()[-20:][::-1], **(_pub(s) if s else {})}


@router.post("/start")
async def start(request: Request):
    mode = (await request.json()).get("mode", "training") if request.headers.get("content-type", "").startswith("application/json") else "training"
    if mode not in ("training", "exam"):
        return _err("Режим: training или exam")
    with _lock:
        s = _new(mode); _save(s)
    return _pub(s)


@router.post("/hint")
async def hint(request: Request):
    cid = (await request.json()).get("id")
    with _lock:
        s = _load()
        if not s:
            return _err("CTF не начат", 409)
        if s["mode"] == "exam":
            return _err("В режиме экзамена подсказок нет")
        if cid not in BY:
            return _err("Нет такого задания")
        if cid not in s["hints"]:
            s["hints"].append(cid)
        _save(s)
    return _pub(s)


@router.post("/submit")
async def submit(request: Request):
    flag = str((await request.json()).get("flag", "")).strip()
    s = _load()
    if not s:
        return _err("CTF не начат", 409)
    if s.get("finished"):
        return _err("Сдано — изменений нет")
    if not OPS_TOKEN:
        return _err("На сервере не задан OPS_TOKEN", 503)
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            m = (await c.post(HOSPITAL + "/ctf/checkflag", headers={"X-Ops-Token": OPS_TOKEN}, json={"flag": flag})).json()
    except Exception:
        return _err("Судья недоступен — запущена ли мишень?", 503)
    cid = m.get("match")
    with _lock:
        s = _load()
        if not cid:
            s["wrong"] += 1; _save(s)
            return JSONResponse({"ok": False, "message": "Это не флаг CTF (или не из этого набора).", **_pub(s)}, status_code=200)
        first = cid not in s["solved"]
        if first:
            s["solved"][cid] = round(time.time() - s["started"], 1)
        _save(s)
        done = len(s["solved"]) == len(CH)
        if done and not s.get("finished"):
            _finish(s)
        return {"ok": True, "message": (f"Верно! {BY[cid][1]} — {BY[cid][2]} (+{BY[cid][3]})" if first else "Уже был засчитан."),
                "owasp": BY[cid][1], "first": first, **_pub(s)}


def _finish(s):
    s["finished"] = time.time()
    _save(s)
    sc = _scores()
    sc.append({"t": time.time(), "mode": s["mode"], "score": _score(s), "solved": len(s["solved"]),
               "sec": round(s["finished"] - s["started"]), "hints": len(s["hints"])})
    SCORES.write_text(json.dumps(sc[-200:], ensure_ascii=False))


@router.post("/finish")
def finish():
    with _lock:
        s = _load()
        if not s:
            return _err("CTF не начат", 409)
        if not s.get("finished"):
            _finish(s)
        return {**_pub(s), "scoreboard": _scores()[-20:][::-1]}
