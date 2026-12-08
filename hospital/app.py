"""City Hospital No.7 — deliberately vulnerable TRAINING web application.

This is a CTF attack/defense target, in the same family as DVWA / OWASP Juice
Shop: every weakness is intentional and documented, the data is fictional, and
the service only ever runs inside an isolated lab network with no internet
egress. Attackers reach it with their own tools and code; defenders harden it
by editing a real file on the server (hardening.json) and watch a real access
log. Nothing here attacks anyone — it is a target you host for your own drills.

Flags (CLX{...}) are derived from FLAG_SEED so every round is unique:
  web-sqli      SQL injection (string-built query)         -> secret in `config` table
  web-idor      missing authorization on patient API       -> another patient's note
  web-traversal path traversal in the file download        -> file outside the web root
  web-auth      client-controlled admin role cookie        -> admin dashboard
  web-steg      flag hidden in a PNG medical scan          -> forensics on the image
  web-backup    forgotten database backup left public      -> credentials dump

Remediation is real: editing hardening.json (re-read on every request) flips a
weakness off and the attacker's exploit stops working. Removing the scan file
or the backup file closes those two. This mirrors a defender patching config.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import sqlite3
import time
from pathlib import Path

from urllib.parse import parse_qs

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response


async def form_data(request: Request) -> dict[str, str]:
    """Parse an application/x-www-form-urlencoded body without python-multipart."""
    raw = (await request.body()).decode("utf-8", "replace")
    return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}

from .stego import make_png

# --------------------------------------------------------------------------- paths & config
ROOT = Path(os.environ.get("HOSPITAL_DIR", "/srv/hospital"))
PUBLIC = ROOT / "public"                 # files the download endpoint is meant to serve
PRIVATE = ROOT / "private"               # files it must NOT serve (traversal target lives here)
DB_PATH = ROOT / "hospital.db"
HARDENING_FILE = ROOT / "hardening.json"
ACCESS_LOG = Path(os.environ.get("HOSPITAL_ACCESS_LOG", ROOT / "access.log"))
SEED = os.environ.get("FLAG_SEED", "dev-seed-change-me")

log = logging.getLogger("hospital")


def flag(key: str) -> str:
    """Deterministic per-round flag, CLX{16 hex}, unique per key and seed."""
    return "CLX{" + hashlib.sha256(f"{SEED}:{key}".encode()).hexdigest()[:16] + "}"


FLAGS = {k: flag(k) for k in ("web-sqli", "web-idor", "web-traversal", "web-auth", "web-steg", "web-backup")}

# Default defense posture: everything OPEN. The defender turns keys on in hardening.json.
HARDENING_DEFAULTS = {
    "sqli_parameterized": False,   # use bound parameters instead of string-built SQL
    "patients_require_owner": False,  # the patient API returns only the caller's own record
    "download_sandboxed": False,   # the download endpoint refuses paths outside PUBLIC
    "admin_real_auth": False,      # the admin area ignores the client-set role cookie
    "backup_removed": False,       # (also achieved by deleting backup.sql)
    "scan_unpublished": False,     # the medical scan with embedded data is no longer served publicly
}


def hardening() -> dict:
    cfg = dict(HARDENING_DEFAULTS)
    try:
        cfg.update(json.loads(HARDENING_FILE.read_text()))
    except Exception:
        pass
    return cfg


# --------------------------------------------------------------------------- fictional data
DOCTORS = [
    ("Иванова А.С.", "Кардиология", "Пн, Ср, Пт"),
    ("Петров В.Н.", "Хирургия", "Вт, Чт"),
    ("Сидорова М.И.", "Терапия", "Пн–Пт"),
    ("Кузнецов Д.А.", "Неврология", "Ср, Пт"),
]
# Fictional patients. One note carries the IDOR flag; admin creds seed the backup flag.
PATIENTS = [
    (1001, "Смирнов Олег",   "1985-03-12", "Гипертония", "контроль давления"),
    (1002, "Орлова Ника",    "1990-07-30", "Аллергия",   "see portal"),
    (1003, "Волков Артём",   "1978-11-02", "Диабет II",  f"архивная выписка: {FLAGS['web-idor']}"),
    (1004, "Зайцева Ира",    "2001-05-19", "Астма",      "ингалятор"),
]


def build_db() -> None:
    ROOT.mkdir(parents=True, exist_ok=True)
    PUBLIC.mkdir(exist_ok=True)
    PRIVATE.mkdir(exist_ok=True)
    if DB_PATH.exists():
        DB_PATH.unlink()
    con = sqlite3.connect(DB_PATH)
    c = con.cursor()
    c.executescript(
        """
        CREATE TABLE config(name TEXT, value TEXT);
        CREATE TABLE patients(id INTEGER PRIMARY KEY, name TEXT, dob TEXT, diagnosis TEXT, note TEXT,
                              login TEXT, password TEXT);
        CREATE TABLE appointments(id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, phone TEXT,
                                  doctor TEXT, ts TEXT);
        """
    )
    c.execute("INSERT INTO config(name,value) VALUES(?,?)", ("vault_secret", FLAGS["web-sqli"]))
    c.execute("INSERT INTO config(name,value) VALUES(?,?)", ("site", "Горбольница №7"))
    for pid, name, dob, diag, note in PATIENTS:
        login = name.split()[0].lower()
        pw = hashlib.md5(f"{login}{pid}".encode()).hexdigest()[:8]  # weak, but not the point here
        c.execute("INSERT INTO patients VALUES(?,?,?,?,?,?,?)", (pid, name, dob, diag, note, login, pw))
    con.commit()
    con.close()

    # Traversal target: a file deliberately placed OUTSIDE the public download folder.
    (PRIVATE / "flag.txt").write_text(FLAGS["web-traversal"] + "\n")
    (PUBLIC / "welcome.txt").write_text("Памятка пациента. Приём по предварительной записи.\n")
    (PUBLIC / "prices.txt").write_text("Консультация — по полису ОМС.\n")

    # Steganography target: a chest scan with the flag in a PNG text chunk.
    png = make_png(hidden={"Comment": f"patient scan — {FLAGS['web-steg']}",
                           "Software": "HospitalPACS 2.1"})
    (PUBLIC / "chest-xray.png").write_bytes(png)

    # Exposed backup: a forgotten SQL dump with admin credentials + a flag.
    backup = (
        "-- hospital DB backup (DO NOT PUBLISH)\n"
        "INSERT INTO staff(login,password,role) VALUES('admin','H0sp!talAdmin','admin');\n"
        f"-- recovery token: {FLAGS['web-backup']}\n"
    )
    (PUBLIC / "backup.sql").write_text(backup)
    if not HARDENING_FILE.exists():
        HARDENING_FILE.write_text(json.dumps(HARDENING_DEFAULTS, indent=2, ensure_ascii=False))


# --------------------------------------------------------------------------- app
app = FastAPI(title="Горбольница №7", docs_url=None, redoc_url=None)
# Isolated lab network only: let the arena page (served from the attacker box) call /ws/*.
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402

app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
PAGE = """<!doctype html><html lang=ru><head><meta charset=utf-8><title>Горбольница №7</title>
<style>body{{font-family:system-ui,Arial;margin:0;background:#eef3f8;color:#13304d}}
header{{background:#1b6ca8;color:#fff;padding:14px 22px;font-size:20px}}
nav a{{color:#1b6ca8;margin-right:14px;text-decoration:none}} main{{padding:22px;max-width:760px}}
.card{{background:#fff;border:1px solid #d6e2ee;border-radius:10px;padding:16px;margin:12px 0}}
input,select{{padding:7px;border:1px solid #bcd;border-radius:6px;margin:4px 0}}
button{{background:#1b6ca8;color:#fff;border:0;border-radius:6px;padding:8px 14px;cursor:pointer}}
small{{color:#6b86a3}}</style></head><body><header><img src="/static/logo.webp" alt="" style="height:30px;vertical-align:middle;border-radius:6px;margin-right:8px">Городская больница №7 <small style="color:#cfe3f4">учебный стенд</small></header>
<nav style="padding:10px 22px;background:#fff;border-bottom:1px solid #d6e2ee">
<a href="/">Главная</a><a href="/doctors">Врачи</a><a href="/appointment">Запись</a>
<a href="/portal">Кабинет пациента</a><a href="/admin">Администрация</a></nav><main>{body}</main>
<footer style="padding:14px 22px"><small>CYBERLAB X · изолированный учебный стенд · данные вымышлены</small></footer></body></html>"""


def render(body: str) -> HTMLResponse:
    return HTMLResponse(PAGE.format(body=body))


def _log(req: Request, status: int, extra: str = "") -> None:
    ip = req.headers.get("x-forwarded-for", req.client.host if req.client else "-").split(",")[0].strip()
    q = ("?" + req.url.query) if req.url.query else ""
    line = (f'{time.strftime("%Y-%m-%dT%H:%M:%S")} {ip} "{req.method} {req.url.path}{q}" {status} '
            f'"{req.headers.get("user-agent", "-")}"{(" " + extra) if extra else ""}')
    try:
        with ACCESS_LOG.open("a") as f:
            f.write(line + "\n")
    except Exception:
        pass
    log.info(line)


@app.middleware("http")
async def access_log(request: Request, call_next):
    resp = await call_next(request)
    _log(request, resp.status_code)
    return resp


def db() -> sqlite3.Connection:
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


# --------------------------------------------------------------------------- ops console (defender)
# The target runs in its own container, so the defender changes its configuration through this
# small authenticated admin API instead of a shell on the box. Enabled only when OPS_TOKEN is set;
# it can only toggle the known hardening keys (it cannot read flags or files).
OPS_TOKEN = os.environ.get("OPS_TOKEN", "")


def _ops_ok(request: Request) -> bool:
    got = request.headers.get("x-ops-token", "")
    return bool(OPS_TOKEN) and hmac.compare_digest(got.encode(), OPS_TOKEN.encode())


@app.get("/ops/hardening")
def ops_get(request: Request):
    if not _ops_ok(request):
        return JSONResponse({"error": "нужен заголовок X-Ops-Token"}, status_code=401)
    return {"hardening": hardening(), "keys": {k: "true/false" for k in HARDENING_DEFAULTS}}


@app.put("/ops/hardening")
async def ops_put(request: Request):
    if not _ops_ok(request):
        return JSONResponse({"error": "нужен заголовок X-Ops-Token"}, status_code=401)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "тело запроса должно быть JSON-объектом"}, status_code=400)
    if not isinstance(body, dict):
        return JSONResponse({"error": "тело запроса должно быть JSON-объектом"}, status_code=400)
    unknown = [k for k in body if k not in HARDENING_DEFAULTS]
    if unknown:
        return JSONResponse({"error": "неизвестные ключи: " + ", ".join(unknown)}, status_code=400)
    cfg = hardening()
    cfg.update({k: bool(v) for k, v in body.items()})
    tmp = HARDENING_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, indent=2))
    tmp.replace(HARDENING_FILE)
    log.info("ops: hardening updated %s", cfg)
    return {"ok": True, "hardening": cfg}


@app.post("/ops/checkflag")
async def ops_checkflag(request: Request):
    """Red vs Blue referee: which flag (if any) a submitted string is. Token-protected; never reveals flags."""
    if not _ops_ok(request):
        return JSONResponse({"error": "нужен заголовок X-Ops-Token"}, status_code=401)
    try:
        got = str((await request.json()).get("flag", "")).strip()
    except Exception:
        got = ""
    key = next((k for k, v in FLAGS.items() if got and hmac.compare_digest(got.encode(), v.encode())), None)
    return {"match": key}


@app.get("/ops/accesslog")
def ops_accesslog(request: Request, limit: int = 2000):
    """Tail of the target's access log for the defending team (token-protected)."""
    if not _ops_ok(request):
        return JSONResponse({"error": "нужен заголовок X-Ops-Token"}, status_code=401)
    try:
        lines = ACCESS_LOG.read_text(errors="replace").splitlines()
    except FileNotFoundError:
        lines = []
    lines = [ln for ln in lines if '"GET /ops/' not in ln and '"POST /ops/' not in ln and '"PUT /ops/' not in ln and " /ws/" not in ln]
    return {"lines": lines[-max(1, min(limit, 5000)):]}


@app.get("/healthz")
def healthz():
    return {"status": "ok", "site": "hospital-7"}


@app.get("/robots.txt", response_class=PlainTextResponse)
def robots():
    return "User-agent: *\nDisallow: /admin\nDisallow: /backup.sql\nDisallow: /portal\n"


@app.get("/", response_class=HTMLResponse)
def home():
    return render(
        '<div class="card"><h2>Добро пожаловать</h2><p>Электронная регистратура городской больницы №7. '
        'Запишитесь на приём или войдите в кабинет пациента.</p></div>'
        '<div class="card"><b>Поиск услуги</b><form action="/api/search" method="get">'
        '<input name="q" placeholder="например: кардиолог"> <button>Найти</button></form>'
        '<small>Поиск возвращает JSON.</small></div>')


@app.get("/doctors", response_class=HTMLResponse)
def doctors():
    rows = "".join(f'<div class="card"><b>{n}</b><br>{spec}<br><small>приём: {days}</small></div>'
                   for n, spec, days in DOCTORS)
    return render("<h2>Наши врачи</h2>" + rows)


@app.get("/appointment", response_class=HTMLResponse)
def appointment_form():
    opts = "".join(f'<option>{n} — {spec}</option>' for n, spec, _ in DOCTORS)
    return render('<h2>Запись на приём</h2><div class="card"><form method="post" action="/appointment">'
                  '<input name="name" placeholder="ФИО"><br><input name="phone" placeholder="Телефон"><br>'
                  f'<select name="doctor">{opts}</select><br><button>Записаться</button></form></div>')


@app.post("/appointment", response_class=HTMLResponse)
async def appointment_save(request: Request):
    f = await form_data(request)
    name, phone, doctor = f.get("name", ""), f.get("phone", ""), f.get("doctor", "")
    con = db()
    con.execute("INSERT INTO appointments(name,phone,doctor,ts) VALUES(?,?,?,?)",
                (name[:80], phone[:40], doctor[:80], time.strftime("%Y-%m-%d %H:%M")))
    con.commit()
    con.close()
    return render(f'<div class="card">✅ {name or "Пациент"}, вы записаны к: {doctor}. Ждём вас!</div>')


# ---- SQL injection: /api/search?q=   (string-built query unless parameterized) -------------
@app.get("/api/search")
def api_search(request: Request, q: str = ""):
    h = hardening()
    con = db()
    try:
        if h["sqli_parameterized"]:
            rows = con.execute("SELECT id,name,diagnosis FROM patients WHERE name LIKE ?",
                               (f"%{q}%",)).fetchall()
        else:
            rows = con.execute(
                f"SELECT id,name,diagnosis FROM patients WHERE name LIKE '%{q}%'").fetchall()  # noqa: S608
        return JSONResponse({"query": q, "results": [dict(r) for r in rows]})
    except Exception as e:
        return JSONResponse({"query": q, "error": str(e)}, status_code=500)
    finally:
        con.close()


# ---- IDOR: /api/patients/{id}  (no ownership check unless hardened) -------------------------
@app.get("/api/patients/{pid}")
def api_patient(pid: int, request: Request):
    h = hardening()
    if h["patients_require_owner"]:
        caller = request.cookies.get("patient_id")
        if caller != str(pid):
            return JSONResponse({"error": "forbidden"}, status_code=403)
    con = db()
    r = con.execute("SELECT id,name,dob,diagnosis,note FROM patients WHERE id=?", (pid,)).fetchone()
    con.close()
    if not r:
        return JSONResponse({"error": "not found"}, status_code=404)
    return JSONResponse(dict(r))


# ---- Patient portal login (weak) ----------------------------------------------------------
@app.get("/portal", response_class=HTMLResponse)
def portal():
    return render('<h2>Кабинет пациента</h2><div class="card"><form method="post" action="/portal/login">'
                  '<input name="login" placeholder="логин"><br><input name="password" type="password" '
                  'placeholder="пароль"><br><button>Войти</button></form>'
                  '<small>Данные карты доступны по номеру пациента.</small></div>')


@app.post("/portal/login", response_class=HTMLResponse)
async def portal_login(request: Request):
    f = await form_data(request)
    login, password = f.get("login", ""), f.get("password", "")
    con = db()
    r = con.execute("SELECT id,name FROM patients WHERE login=? AND password=?", (login, password)).fetchone()
    con.close()
    if not r:
        return render('<div class="card">Неверный логин или пароль. <a href="/portal">назад</a></div>')
    resp = render(f'<div class="card">Здравствуйте, {r["name"]}! Ваш номер пациента: {r["id"]}.<br>'
                  f'Карта: <a href="/api/patients/{r["id"]}">/api/patients/{r["id"]}</a></div>')
    resp.set_cookie("patient_id", str(r["id"]))
    return resp


# ---- File download: path traversal --------------------------------------------------------
@app.get("/download")
def download(request: Request, file: str = "welcome.txt"):
    h = hardening()
    if h["download_sandboxed"]:
        name = os.path.basename(file)                 # sandboxed: basename only, stays in PUBLIC
        target = (PUBLIC / name).resolve()
        if not str(target).startswith(str(PUBLIC.resolve())) or not target.is_file():
            return PlainTextResponse("not found", status_code=404)
    else:
        target = (PUBLIC / file)                      # vulnerable: attacker-controlled path, no check
    try:
        data = Path(target).read_bytes()
    except Exception:
        return PlainTextResponse("not found", status_code=404)
    media = "image/png" if str(target).endswith(".png") else "application/octet-stream"
    return Response(data, media_type=media)


# ---- Exposed public files (backup, scan) --------------------------------------------------
@app.get("/backup.sql")
def backup(request: Request):
    h = hardening()
    f = PUBLIC / "backup.sql"
    if h["backup_removed"] or not f.exists():
        return PlainTextResponse("not found", status_code=404)
    return PlainTextResponse(f.read_text())


@app.get("/static/logo.webp")
def logo():
    return Response((Path(__file__).parent / "static" / "logo.webp").read_bytes(), media_type="image/webp")


@app.get("/static/scans/chest-xray.png")
def scan():
    f = PUBLIC / "chest-xray.png"
    if not f.exists() or hardening().get("scan_unpublished"):
        return PlainTextResponse("not found", status_code=404)
    return Response(f.read_bytes(), media_type="image/png")


@app.get("/uploads", response_class=HTMLResponse)
@app.get("/uploads/", response_class=HTMLResponse)
def uploads():
    items = "".join(f'<li><a href="/download?file={p.name}">{p.name}</a></li>'
                    for p in sorted(PUBLIC.iterdir()) if p.is_file())
    return render(f"<h2>Index of /uploads</h2><ul>{items}</ul>")


# ---- Admin area: client-controlled role cookie --------------------------------------------
@app.get("/admin", response_class=HTMLResponse)
def admin(request: Request):
    h = hardening()
    if h["admin_real_auth"]:
        token = request.cookies.get("admin_token", "")
        expected = hmac.new(SEED.encode(), b"admin", hashlib.sha256).hexdigest()
        if not hmac.compare_digest(token, expected):
            return HTMLResponse(render('<div class="card">403 — требуется вход администратора.</div>').body,
                                status_code=403)
    else:
        if request.cookies.get("role") != "admin":
            return render('<div class="card"><h2>Вход для сотрудников</h2>'
                          '<p>Доступ только для роли <code>admin</code>.</p></div>')
    con = db()
    appts = con.execute("SELECT name,phone,doctor,ts FROM appointments ORDER BY id DESC LIMIT 10").fetchall()
    con.close()
    rows = "".join(f"<tr><td>{a['name']}</td><td>{a['phone']}</td><td>{a['doctor']}</td><td>{a['ts']}</td></tr>"
                   for a in appts) or "<tr><td colspan=4><small>записей нет</small></td></tr>"
    return render(f'<h2>Панель администрации</h2><div class="card">Служебный токен: <code>{FLAGS["web-auth"]}</code></div>'
                  f'<div class="card"><b>Последние записи</b><table>{rows}</table></div>')


from .worldskills import router as ws_router  # noqa: E402  (after FLAGS/PUBLIC/app are defined)
from .ctf import router as ctf_router  # noqa: E402

app.include_router(ws_router)
app.include_router(ctf_router)


@app.on_event("startup")
def _startup():
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    build_db()
    log.info("hospital target ready: %d flags, dir=%s", len(FLAGS), ROOT)


if __name__ == "__main__":
    import uvicorn
    build_db()
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", "8070")))
