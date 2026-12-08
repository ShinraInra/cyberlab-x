"""Red vs Blue - two teams, one live target (the lab hospital site), one scoreboard.

Red team: finds the vulnerabilities of the lab hospital site and submits the flags.
Blue team: watches the target's real access log, reports attacks it can prove from the log,
and closes the vulnerabilities through the hospital ops console. A vulnerability counts as
closed only when the referee's re-attack fails (same checks as the championship).

Scoring (all from real state, nothing simulated):
  red   +10  per flag captured (first capture)
  blue  +8   per vulnerability closed before red captured it, +3 after
             (only after blue has proven that attack from the log - no blind patching)
  blue  +4   per correct attack report (attack class + source IP backed by the access log)
  blue  -2   per wrong report (anti-guessing)
Each team joins with its own PIN (shown only to the organiser who started the match).
Targets are limited to the lab hospital (hospital:8070) - nothing else is reachable.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import unquote_plus

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

HOME = Path(os.environ.get("TERM_WORKDIR", os.path.expanduser("~")))
DIR = HOME / ".redblue"
STATE = DIR / "match.json"
HOSPITAL = os.environ.get("HOSPITAL_INTERNAL", "http://hospital:8070").rstrip("/")
OPS_TOKEN = os.environ.get("OPS_TOKEN", "")
router = APIRouter(prefix="/rb", tags=["red-vs-blue"])
_lock = threading.Lock()

# key, title, flag id, defence task id at /ws/score, ops hardening key
VULNS = [
    ("sqli", "SQL-инъекция в поиске услуг", "web-sqli", "B1", "sqli_parameterized"),
    ("idor", "IDOR: чужие карты пациентов", "web-idor", "B2", "patients_require_owner"),
    ("traversal", "Обход пути в /download", "web-traversal", "B3", "download_sandboxed"),
    ("admin", "Обход авторизации /admin", "web-auth", "B4", "admin_real_auth"),
    ("backup", "Открытая копия базы", "web-backup", "B5", "backup_removed"),
    ("steg", "Данные в медицинском снимке", "web-steg", "B6", "scan_unpublished"),
]
V = {v[0]: v for v in VULNS}
FLAG2V = {v[2]: v[0] for v in VULNS}
DUR = {"30": 30, "45": 45, "60": 60, "90": 90}

LOG_RE = re.compile(r'^(\S+) (\S+) "(\w+) ([^"]*)" (\d{3})')


def _sig(path_q: str) -> str | None:
    """Attack class of one request (what the blue team must recognise in the log)."""
    p = unquote_plus(path_q).lower()
    if p.startswith("/api/search") and ("'" in p or "union" in p or "--" in p or '"' in p):
        return "sqli"
    if p.startswith("/download") and (".." in p or "/etc/" in p or "private" in p):
        return "traversal"
    if p.startswith("/admin"):
        return "admin"
    if p.startswith("/backup"):
        return "backup"
    if p.startswith("/static/scans/"):
        return "steg"
    if re.match(r"^/api/patients/\d+", p):
        return "idor-candidate"
    return None


def _parse(lines: list[str], since: float) -> list[dict]:
    out = []
    for ln in lines:
        m = LOG_RE.match(ln)
        if not m:
            continue
        try:
            t = time.mktime(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S"))
        except ValueError:
            continue
        if t < since - 1 or m.group(2) in ("127.0.0.1", "::1"):   # referee re-attacks run inside the target
            continue
        out.append({"t": t, "ip": m.group(2), "method": m.group(3), "path": m.group(4), "status": int(m.group(5)),
                    "sig": _sig(m.group(4)), "raw": ln})
    # IDOR = one source enumerating several different patient cards
    ids: dict[str, set] = {}
    for e in out:
        if e["sig"] == "idor-candidate":
            ids.setdefault(e["ip"], set()).add(e["path"].split("?")[0])
    for e in out:
        if e["sig"] == "idor-candidate":
            e["sig"] = "idor" if len(ids.get(e["ip"], ())) >= 2 else None
    return out


def _load():
    try:
        return json.loads(STATE.read_text())
    except Exception:
        return None


def _save(s):
    DIR.mkdir(parents=True, exist_ok=True)
    t = STATE.with_suffix(".tmp"); t.write_text(json.dumps(s, ensure_ascii=False)); t.replace(STATE)


def _err(m, code=400):
    return JSONResponse({"error": m}, status_code=code)


def _ops_headers():
    return {"X-Ops-Token": OPS_TOKEN}


async def _defended() -> dict:
    """Re-attack results from the referee (/ws/score defence checks)."""
    try:
        async with httpx.AsyncClient(timeout=20) as c:
            r = await c.get(HOSPITAL + "/ws/score")
            tasks = {t["id"]: t["done"] for m in r.json()["modules"] for t in m["tasks"]}
        return {k: bool(tasks.get(v[3])) for k, v in V.items()}
    except Exception:
        return {}


def _now(s):
    return min(time.time(), s["ends"]) if not s.get("over") else s["over_at"]


def _score(s) -> dict:
    red = 10 * len(s["captured"])
    blue = sum(8 if c["before_red"] else 3 for c in s["closed"].values())
    blue += sum(4 if r["ok"] else -2 for r in s["reports"])
    return {"red": red, "blue": max(0, blue)}


def _event(s, team, text):
    s["events"].append({"t": round(_now(s) - s["started"]), "team": team, "text": text})


async def _refresh(s):
    """Record vulnerabilities that the re-attack now shows as closed."""
    if s.get("over"):
        return
    d = await _defended()
    proven = {r["vuln"] for r in s["reports"] if r["ok"]}
    for k, closed in d.items():
        if closed and k not in s["closed"] and k in proven:
            s["closed"][k] = {"t": round(_now(s) - s["started"]), "before_red": k not in s["captured"]}
            _event(s, "blue", f"Закрыта уязвимость: {V[k][1]} (проверено повторной атакой)"
                   + ("" if k not in s["captured"] else " — уже после захвата флага"))
    if time.time() >= s["ends"]:
        s["over"] = True; s["over_at"] = s["ends"]
        _event(s, "ref", "Время матча вышло.")


def _public(s, team=None):
    sc = _score(s)
    out = {"started": s["started"], "ends": s["ends"], "now": time.time(), "over": bool(s.get("over")),
           "score": sc, "events": s["events"][-60:], "team": team,
           "vulns": [{"key": k, "title": t, "captured": k in s["captured"], "closed": k in s["closed"]} for k, t, *_ in VULNS],
           "reports": [{"vuln": r["vuln"], "ip": r["ip"], "ok": r["ok"], "t": r["t"]} for r in s["reports"]] if team == "blue" or s.get("over") else None,
           "winner": (("red" if sc["red"] > sc["blue"] else "blue" if sc["blue"] > sc["red"] else "draw") if s.get("over") else None)}
    return out


def _team(request: Request, s) -> str | None:
    pin = request.headers.get("x-team-pin", "")
    for t in ("red", "blue"):
        if pin and secrets.compare_digest(pin, s["pins"][t]):
            return t
    return None


@router.post("/start")
async def start(request: Request):
    b = await request.json()
    dur = DUR.get(str(b.get("minutes", "45")))
    if not dur:
        return _err("Длительность: 30, 45, 60 или 90 минут")
    if not OPS_TOKEN:
        return _err("На сервере не задан OPS_TOKEN — консоль больницы недоступна", 503)
    try:
        async with httpx.AsyncClient(timeout=20) as c:
            await c.post(HOSPITAL + "/ws/reset")
            await c.put(HOSPITAL + "/ops/hardening", headers=_ops_headers(), json={v[4]: False for v in VULNS})
    except Exception:
        return _err("Сайт больницы недоступен — запустите лабораторию целиком", 503)
    now = time.time()
    s = {"started": now, "ends": now + dur * 60, "pins": {"red": f"{secrets.randbelow(10**6):06d}", "blue": f"{secrets.randbelow(10**6):06d}"},
         "captured": {}, "closed": {}, "reports": [], "events": [], "over": False}
    while s["pins"]["blue"] == s["pins"]["red"]:
        s["pins"]["blue"] = f"{secrets.randbelow(10**6):06d}"
    _event(s, "ref", f"Матч начат: {dur} мин. Все уязвимости открыты.")
    with _lock:
        _save(s)
    return {"pins": s["pins"], **_public(s)}


@router.post("/join")
async def join(request: Request):
    s = _load()
    if not s:
        return _err("Матч не начат", 409)
    t = _team(request, s)
    if not t:
        return _err("Неверный PIN команды", 403)
    return {"team": t}


@router.get("/state")
async def state(request: Request):
    s = _load()
    if not s:
        return {"active": False}
    await _refresh(s)
    with _lock:
        _save(s)
    return {"active": True, **_public(s, _team(request, s))}


@router.post("/red/flag")
async def red_flag(request: Request):
    s = _load()
    if not s:
        return _err("Матч не начат", 409)
    if _team(request, s) != "red":
        return _err("Только для красной команды (PIN)", 403)
    if s.get("over") or time.time() >= s["ends"]:
        return _err("Матч окончен")
    flag = str((await request.json()).get("flag", "")).strip()[:200]
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            m = (await c.post(HOSPITAL + "/ops/checkflag", headers=_ops_headers(), json={"flag": flag})).json().get("match")
    except Exception:
        return _err("Судья недоступен", 503)
    if not m:
        return {"ok": False, "message": "Не флаг этого стенда."}
    k = FLAG2V[m]
    if k in s["captured"]:
        return {"ok": False, "message": "Этот флаг уже засчитан."}
    s["captured"][k] = {"t": round(time.time() - s["started"])}
    _event(s, "red", f"Захвачен флаг: {V[k][1]}")
    with _lock:
        _save(s)
    return {"ok": True, "message": f"Флаг засчитан: {V[k][1]} (+10)", **_public(s, "red")}


@router.get("/blue/logs")
async def blue_logs(request: Request):
    s = _load()
    if not s:
        return _err("Матч не начат", 409)
    if _team(request, s) != "blue":
        return _err("Только для синей команды (PIN)", 403)
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            lines = (await c.get(HOSPITAL + "/ops/accesslog", headers=_ops_headers())).json().get("lines", [])
    except Exception:
        return _err("Журнал недоступен", 503)
    ev = _parse(lines, s["started"])
    return {"lines": [e["raw"] for e in ev][-1500:]}


@router.post("/blue/report")
async def blue_report(request: Request):
    """Blue reports an attack: class + source IP. Correct only if the access log proves it."""
    s = _load()
    if not s:
        return _err("Матч не начат", 409)
    if _team(request, s) != "blue":
        return _err("Только для синей команды (PIN)", 403)
    if s.get("over") or time.time() >= s["ends"]:
        return _err("Матч окончен")
    b = await request.json()
    vk, ip = str(b.get("vuln", "")), str(b.get("ip", "")).strip()
    if vk not in V or not re.fullmatch(r"[0-9a-fA-F:.]{3,45}", ip):
        return _err("Укажите тип атаки и IP-адрес источника из журнала")
    if any(r["vuln"] == vk and r["ok"] for r in s["reports"]):
        return _err("Эта атака уже зафиксирована")
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            lines = (await c.get(HOSPITAL + "/ops/accesslog", headers=_ops_headers())).json().get("lines", [])
    except Exception:
        return _err("Журнал недоступен", 503)
    ok = any(e["sig"] == vk and e["ip"] == ip for e in _parse(lines, s["started"]))
    s["reports"].append({"vuln": vk, "ip": ip, "ok": ok, "t": round(time.time() - s["started"])})
    _event(s, "blue", f"Зафиксирована атака: {V[vk][1]} с {ip}" if ok else "Ложный доклад об атаке (−2)")
    with _lock:
        _save(s)
    return {"ok": ok, "message": ("Подтверждено журналом (+4)" if ok else "В журнале нет такой атаки с этого адреса (−2)"), **_public(s, "blue")}


@router.get("/blue/hardening")
async def blue_hardening_get(request: Request):
    s = _load()
    if not s or _team(request, s) != "blue":
        return _err("Только для синей команды (PIN)", 403)
    async with httpx.AsyncClient(timeout=10) as c:
        return (await c.get(HOSPITAL + "/ops/hardening", headers=_ops_headers())).json()


@router.put("/blue/hardening")
async def blue_hardening_put(request: Request):
    """Blue changes the target configuration (same ops API as from the terminal)."""
    s = _load()
    if not s or _team(request, s) != "blue":
        return _err("Только для синей команды (PIN)", 403)
    if s.get("over") or time.time() >= s["ends"]:
        return _err("Матч окончен")
    body = await request.json()
    if not isinstance(body, dict):
        return _err("Нужен JSON-объект")
    key2v = {v[4]: v[0] for v in VULNS}
    proven = {r["vuln"] for r in s["reports"] if r["ok"]}
    blind = [k for k, val in body.items() if val and key2v.get(k) and key2v[k] not in proven]
    if blind:
        return _err("Сначала зафиксируйте атаку по журналу: нельзя закрывать уязвимость вслепую (" + ", ".join(blind) + ")")
    async with httpx.AsyncClient(timeout=10) as c:
        r = await c.put(HOSPITAL + "/ops/hardening", headers=_ops_headers(), json=body)
    await _refresh(s)
    with _lock:
        _save(s)
    return JSONResponse(r.json(), status_code=r.status_code)


@router.post("/finish")
async def finish(request: Request):
    s = _load()
    if not s:
        return _err("Матч не начат", 409)
    if not _team(request, s):
        return _err("Нужен PIN команды", 403)
    await _refresh(s)
    if not s.get("over"):
        s["over"] = True; s["over_at"] = time.time()
        _event(s, "ref", "Матч остановлен досрочно.")
    with _lock:
        _save(s)
    return _public(s)
