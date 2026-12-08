"""OWASP Top 10 (2021) CTF — ten deliberately vulnerable endpoints on the lab hospital site.

Each challenge is a real weakness of one OWASP category. Exploiting it the intended way
(inside this isolated lab, against this site only) reveals a flag CLX{...}. Nothing here
reaches outside the lab: the one request-forwarding challenge (A10) is restricted to a
single internal lab URL by an allowlist — arbitrary hosts are refused by design.

Flags are per-round (depend on FLAG_SEED). The platform validates them through the
token-protected /ctf/checkflag; this module never returns a flag except by solving its
challenge.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
import time
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response

SEED = os.environ.get("FLAG_SEED", "dev-seed-change-me")
OPS_TOKEN = os.environ.get("OPS_TOKEN", "")
ROOT = Path(os.environ.get("HOSPITAL_DIR", "/srv/hospital"))
router = APIRouter(prefix="/ctf", tags=["owasp-ctf"])


def cflag(key: str) -> str:
    return "CLX{" + hashlib.sha256(f"{SEED}:ctf:{key}".encode()).hexdigest()[:16] + "}"


# id, OWASP code, title, points, hint (a nudge, never a walkthrough)
CHALLENGES = [
    ("a01", "A01:2021", "Нарушение контроля доступа", 10,
     "Есть страница отчёта, которая решает, что вам можно, по тому, что вы сами ей сообщаете о себе. GET /ctf/a01/report"),
    ("a02", "A02:2021", "Криптографические сбои", 15,
     "После /ctf/a02/login вам выдают «сессию». Посмотрите, из чего она на самом деле состоит — её легко прочитать и собрать заново. Нужна сессия администратора на /ctf/a02/vault."),
    ("a03", "A03:2021", "Внедрение (SQL-инъекция)", 15,
     "Поиск сотрудников /ctf/a03/staff?q= подставляет ввод в запрос к базе без обработки. В базе есть служебная таблица."),
    ("a04", "A04:2021", "Небезопасный дизайн", 20,
     "Сброс пароля /ctf/a04/reset?user= выдаёт код восстановления. Подумайте, можно ли его предсказать для чужого аккаунта (например, admin), а затем войти на /ctf/a04/activate?user=&code="),
    ("a05", "A05:2021", "Небезопасная конфигурация", 10,
     "На /ctf/a05/ в ответе есть подсказка о режиме работы приложения. Что-то служебное забыли выключить."),
    ("a06", "A06:2021", "Уязвимые и устаревшие компоненты", 15,
     "Загляните в заголовки ответа /ctf/a06/. Старый компонент обслуживает служебный путь, который в новых версиях давно закрыт."),
    ("a07", "A07:2021", "Ошибки идентификации и аутентификации", 20,
     "Вход /ctf/a07/login выдаёт идентификатор сессии. Посмотрите на несколько подряд — закономерность позволяет попасть в чужую сессию на /ctf/a07/account?sid="),
    ("a08", "A08:2021", "Нарушение целостности ПО и данных", 20,
     "Эндпоинт обновления /ctf/a08/update принимает данные вместе с «подписью». Проверьте, как именно считается подпись — доверять клиенту здесь нельзя."),
    ("a09", "A09:2021", "Недостатки журналирования и мониторинга", 10,
     "Служебный просмотр журнала /ctf/a09/logs отдаёт слишком много. В одной из строк попало то, чего в журнале быть не должно."),
    ("a10", "A10:2021", "Подделка запросов на стороне сервера (SSRF)", 25,
     "«Загрузка логотипа по ссылке» /ctf/a10/fetch?url= ходит в сеть сама. Её можно уговорить сходить на внутренний служебный адрес лаборатории (только внутри лаборатории)."),
]
CH = {c[0]: c for c in CHALLENGES}
FLAGS = {c[0]: cflag(c[0]) for c in CHALLENGES}
FLAG2ID = {v: k for k, v in FLAGS.items()}


# --------------------------------------------------------------------------- helpers
def _deny(msg, code=403, **extra):
    return JSONResponse({"ok": False, "подсказка": msg, **extra}, status_code=code)


def _won(cid, note=""):
    return {"ok": True, "flag": FLAGS[cid], "сообщение": f"Флаг получен ({CH[cid][1]}). {note}".strip()}


# =========================================================================== index
@router.get("")
@router.get("/")
def ctf_index():
    return {"ctf": "OWASP Top 10 (2021) — Горбольница №7",
            "challenges": [{"id": c[0], "owasp": c[1], "title": c[2], "points": c[3]} for c in CHALLENGES],
            "note": "Решайте внутри лаборатории, сдавайте флаги на платформе."}


# --------------------------------------------------------------------------- A01 Broken Access Control
@router.get("/a01/report")
def a01(role: str = "guest"):
    # The server trusts a client-supplied role instead of checking a real session.
    if role.lower() == "admin":
        return _won("a01", "Роль нужно проверять на сервере, а не верить клиенту.")
    return _deny("Раздел только для роли admin. Сейчас ваша роль: " + role, code=403, your_role=role)


# --------------------------------------------------------------------------- A02 Cryptographic Failures
@router.get("/a02/login")
def a02_login():
    token = base64.urlsafe_b64encode(json.dumps({"user": "patient", "role": "user"}).encode()).decode()
    return {"session": token, "подсказка": "Это ваша сессия. Загляните внутрь."}


@router.get("/a02/vault")
def a02_vault(request: Request):
    tok = request.query_params.get("session", "")
    try:
        data = json.loads(base64.urlsafe_b64decode(tok + "==="))
    except Exception:
        return _deny("Передайте ?session=<ваш токен из /ctf/a02/login>.")
    if data.get("role") == "admin":
        return _won("a02", "Токен без подписи — его может подделать кто угодно. Нужна подпись (HMAC/JWT).")
    return _deny("Нужна сессия с ролью admin. Сейчас: " + str(data.get("role")))


# --------------------------------------------------------------------------- A03 Injection (SQLi)
def _a03_db() -> sqlite3.Connection:
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE staff(id INTEGER, name TEXT, dept TEXT)")
    con.executemany("INSERT INTO staff VALUES(?,?,?)",
                    [(1, "Иванова", "Кардиология"), (2, "Петров", "Хирургия"), (3, "Сидорова", "Терапия")])
    con.execute("CREATE TABLE secret_notes(id INTEGER, note TEXT)")
    con.execute("INSERT INTO secret_notes VALUES(1,?)", (FLAGS["a03"],))
    con.commit()
    return con


@router.get("/a03/staff")
def a03(q: str = ""):
    con = _a03_db()
    sql = "SELECT name, dept FROM staff WHERE name LIKE '%" + q + "%'"   # intentionally string-built
    try:
        rows = con.execute(sql).fetchall()
    except Exception as e:
        return JSONResponse({"ok": False, "sql_error": str(e), "подсказка": "Ошибка SQL выдаёт структуру запроса — используйте её."}, status_code=200)
    finally:
        con.close()
    found = [r for r in rows if isinstance(r[0], str) and r[0].startswith("CLX{")]
    return {"results": rows, "ok": bool(found), **({"flag": found[0][0]} if found else {})}


# --------------------------------------------------------------------------- A04 Insecure Design (predictable reset)
def _a04_code(user: str) -> str:
    return hashlib.md5(f"reset:{user.lower()}".encode()).hexdigest()[:6]   # predictable by design


@router.get("/a04/reset")
def a04_reset(user: str = ""):
    if not user:
        return _deny("Укажите ?user= (например, patient). А цель — admin.", code=400)
    if user.lower() == "admin":
        return _deny("Для admin код по почте не показываем. Но алгоритм один для всех…", code=403)
    return {"user": user, "код_восстановления": _a04_code(user),
            "подсказка": "Код считается одинаково для всех пользователей. Как он получается?"}


@router.get("/a04/activate")
def a04_activate(user: str = "", code: str = ""):
    if user.lower() == "admin" and code == _a04_code("admin"):
        return _won("a04", "Код восстановления должен быть случайным и одноразовым, а не вычислимым из имени.")
    return _deny("Неверный код восстановления для " + (user or "—") + ".")


# --------------------------------------------------------------------------- A05 Security Misconfiguration (debug left on)
@router.get("/a05/", response_class=HTMLResponse)
@router.get("/a05", response_class=HTMLResponse)
def a05_index():
    return HTMLResponse("<h3>Портал Горбольницы №7</h3><!-- DEBUG=1; служебная консоль: /ctf/a05/debug -->"
                        "<p>Если что-то не работает, включён режим отладки.</p>")


@router.get("/a05/debug")
def a05_debug():
    return {"ok": True, "flag": FLAGS["a05"], "env": {"DEBUG": True, "APP": "hospital-portal"},
            "сообщение": "Отладочную консоль нельзя оставлять доступной в проде."}


# --------------------------------------------------------------------------- A06 Vulnerable & Outdated Components
@router.get("/a06/", response_class=HTMLResponse)
@router.get("/a06", response_class=HTMLResponse)
def a06_index():
    return HTMLResponse("<h3>Файловый модуль</h3><p>Загрузка документов пациентов.</p>",
                        headers={"Server": "MedFileLib/1.2.3 (легаси)", "X-Powered-By": "MedFileLib/1.2.3"})


@router.get("/a06/_fileop")
def a06_fileop(action: str = ""):
    # A path that only the old 1.2.3 component still exposes (removed in newer versions).
    if action == "legacy-export":
        return {"ok": True, "flag": FLAGS["a06"], "сообщение": "Старый компонент оставил опасный путь. Обновляйте зависимости."}
    return _deny("Неизвестное действие. Старые версии MedFileLib поддерживали устаревшие операции.", code=404)


# --------------------------------------------------------------------------- A07 Auth Failures (predictable session id)
@router.get("/a07/login")
def a07_login():
    # Sequential, time-based session id — guessable.
    sid = 100000 + int(time.time()) % 1000
    return {"sid": sid, "role": "patient", "подсказка": "Войдите пару раз подряд и сравните sid."}


@router.get("/a07/account")
def a07_account(sid: str = ""):
    try:
        n = int(sid)
    except ValueError:
        return _deny("Укажите ?sid=<число>.", code=400)
    # The administrator session sits just below the patient range.
    if n == 100000 - 7:
        return _won("a07", "Идентификаторы сессий должны быть случайными и длинными, иначе их подбирают.")
    if 99000 <= n < 101000:
        return _deny(f"Сессия {n}: обычный пациент. Админская — чуть ниже диапазона пациентов.")
    return _deny(f"Нет активной сессии {n}.", code=404)


# --------------------------------------------------------------------------- A08 Integrity Failures (forgeable signature)
@router.post("/a08/update")
async def a08_update(request: Request):
    try:
        body = await request.json()
    except Exception:
        return _deny('Пришлите JSON: {"config":"...","sig":"..."}.', code=400)
    cfg, sig = str(body.get("config", "")), str(body.get("sig", ""))
    # "Integrity check" that the client can reproduce — it is not a secret-keyed signature.
    expect = hashlib.md5(("integrity:" + cfg).encode()).hexdigest()
    if cfg == "role=admin" and sig == expect:
        return _won("a08", "Подпись без секретного ключа ничего не доказывает. Нужен серверный секрет (HMAC).")
    if sig == expect:
        return _deny('Подпись верна, но нужен config=role=admin.')
    return _deny("Неверная подпись. Как сервер её считает?")


# --------------------------------------------------------------------------- A09 Logging Failures (sensitive data in logs)
@router.get("/a09/logs", response_class=PlainTextResponse)
def a09_logs():
    lines = [
        "2026-12-05T03:20:11 INFO  login user=patient ok",
        "2026-12-05T03:20:12 INFO  GET /appointment 200",
        f"2026-12-05T03:20:13 DEBUG password-reset token issued: {FLAGS['a09']}",   # must never be logged
        "2026-12-05T03:20:15 INFO  GET /doctors 200",
        "2026-12-05T03:20:19 WARN  slow query 1.2s",
    ]
    return PlainTextResponse("\n".join(lines) + "\n")


# --------------------------------------------------------------------------- A10 SSRF (lab-internal only)
_A10_SELF = f"http://127.0.0.1:{os.environ.get('PORT', '8070')}"
_A10_ALLOWED = {_A10_SELF + "/ctf/a10/internal", "http://localhost:" + os.environ.get("PORT", "8070") + "/ctf/a10/internal"}


@router.get("/a10/internal")
def a10_internal(request: Request):
    # "Internal metadata" that should be unreachable from outside. Only the server itself may read it.
    if (request.client.host if request.client else "") not in ("127.0.0.1", "::1"):
        return _deny("Этот адрес — только для внутренних служб.", code=403)
    return {"internal": True, "flag": FLAGS["a10"]}


@router.get("/a10/fetch")
async def a10_fetch(url: str = ""):
    import httpx
    if not url:
        return _deny("Укажите ?url=<ссылка на логотип>. Что если указать внутренний адрес?", code=400)
    u = url.strip()
    # Strict lab allowlist: only the one internal lab URL. External/other hosts are refused by design.
    if u not in _A10_ALLOWED:
        return _deny("Разрешены только внутренние адреса лаборатории. Служебный путь: /ctf/a10/internal "
                     "на самом сервере. (Внешние адреса заблокированы.)", code=400, tried=u)
    try:
        async with httpx.AsyncClient(timeout=5) as c:
            r = await c.get(u)
        return {"ok": True, "fetched": u, "body": r.json()}
    except Exception as e:
        return _deny("Не удалось получить " + u + ": " + str(e), code=502)


# --------------------------------------------------------------------------- referee (token-protected)
@router.post("/checkflag")
async def checkflag(request: Request):
    got = request.headers.get("x-ops-token", "")
    if not OPS_TOKEN or not hmac.compare_digest(got.encode(), OPS_TOKEN.encode()):
        return JSONResponse({"error": "нужен X-Ops-Token"}, status_code=401)
    try:
        flag = str((await request.json()).get("flag", "")).strip()
    except Exception:
        flag = ""
    cid = FLAG2ID.get(flag)
    return {"match": cid, "owasp": CH[cid][1] if cid else None, "points": CH[cid][3] if cid else 0}
