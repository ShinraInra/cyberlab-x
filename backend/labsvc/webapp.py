"""Deliberately vulnerable TRAINING web application ("ACME Intranet").

Runs ONLY inside the isolated lab network (web-01, 10.66.0.10:80).
Every weakness is switchable from the backend through the node control API,
so Blue Team remediation really changes the behaviour Red Team observes.

Weaknesses (when enabled):
  sqli      - /search?q=      string-concatenated SQL query (SQLite)
  xss       - /greet?name=    reflected, unescaped output
  idor      - /api/profile/N  no authorization check
  env_leak  - /.env           test secrets published by mistake
  backup    - /backup/config.bak  forgotten backup with DB credentials
"""
from __future__ import annotations

import html
import sqlite3
import time
from typing import Callable

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

PAGE = """<!doctype html><html><head><title>ACME Intranet (training)</title></head>
<body style="font-family:sans-serif;background:#f4f4f4"><h2>ACME Intranet</h2>{body}
<hr><small>CYBERLAB X training target &mdash; isolated lab network only</small></body></html>"""


def _new_db(flags: dict) -> sqlite3.Connection:
    con = sqlite3.connect(":memory:", check_same_thread=False)
    cur = con.cursor()
    cur.executescript(
        """
        CREATE TABLE products(id INTEGER PRIMARY KEY, name TEXT, price REAL);
        CREATE TABLE users(id INTEGER PRIMARY KEY, username TEXT, email TEXT, role TEXT, note TEXT);
        CREATE TABLE secrets(id INTEGER PRIMARY KEY, name TEXT, value TEXT);
        """
    )
    cur.executemany(
        "INSERT INTO products(name, price) VALUES (?, ?)",
        [("Laptop X1", 1299.0), ("Laptop Air", 999.0), ("Router AC", 149.0),
         ("Switch 24p", 319.0), ("Firewall Box", 799.0), ("USB Key", 19.0)],
    )
    cur.executemany(
        "INSERT INTO users(id, username, email, role, note) VALUES (?, ?, ?, ?, ?)",
        [
            (1, "admin", "admin@acme.lab", "admin", f"recovery code: {flags.get('idor', 'n/a')}"),
            (2, "guest", "guest@acme.lab", "user", "welcome!"),
            (3, "j.doe", "jdoe@acme.lab", "user", "vacation until monday"),
        ],
    )
    cur.execute("INSERT INTO secrets(name, value) VALUES (?, ?)", ("vault_master", flags.get("sqli", "n/a")))
    con.commit()
    return con


class WebState:
    def __init__(self) -> None:
        self.vulns: dict[str, bool] = {}
        self.flags: dict[str, str] = {}
        self.db = _new_db({})
        self.server_banner = "nginx/1.10.3"

    def apply(self, cfg: dict) -> None:
        self.vulns = dict(cfg.get("vulns", {}))
        new_flags = dict(cfg.get("flags", {}))
        if new_flags != self.flags:
            self.flags = new_flags
            self.db = _new_db(self.flags)
        self.server_banner = cfg.get("server_banner", self.server_banner)


def create_webapp(state: WebState, report: Callable[[dict], None]) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def access_log(request: Request, call_next):
        t0 = time.time()
        response = await call_next(request)
        response.headers["Server"] = state.server_banner
        try:
            report({
                "type": "http_access",
                "node": "web-01",
                "port": 80,
                "src": request.client.host if request.client else "?",
                "method": request.method,
                "path": request.url.path,
                "query": request.url.query,
                "status": response.status_code,
                "ua": request.headers.get("user-agent", ""),
                "ms": round((time.time() - t0) * 1000, 1),
            })
        except Exception:  # logging must never break the target
            pass
        return response

    @app.get("/", response_class=HTMLResponse)
    async def index():
        return PAGE.format(body="""
        <p>Welcome to the internal portal.</p>
        <ul><li><a href="/search?q=laptop">Product search</a></li>
        <li><a href="/greet?name=guest">Greeting service</a></li>
        <li><a href="/api/profile/2">My profile (API)</a></li></ul>""")

    @app.get("/robots.txt", response_class=PlainTextResponse)
    async def robots():
        return "User-agent: *\nDisallow: /backup/\nDisallow: /api/\n"

    @app.get("/search", response_class=HTMLResponse)
    async def search(q: str = ""):
        cur = state.db.cursor()
        try:
            if state.vulns.get("sqli"):
                sql = f"SELECT id, name, price FROM products WHERE name LIKE '%{q}%'"
                rows = cur.execute(sql).fetchall()
            else:
                rows = cur.execute(
                    "SELECT id, name, price FROM products WHERE name LIKE ?", (f"%{q}%",)
                ).fetchall()
        except sqlite3.Error as exc:
            if state.vulns.get("sqli"):
                return HTMLResponse(PAGE.format(body=f"<pre>Database error: {html.escape(str(exc))}</pre>"), 500)
            return HTMLResponse(PAGE.format(body="<p>Search failed.</p>"), 400)
        body = "".join(
            f"<tr><td>{html.escape(str(r[0]))}</td><td>{html.escape(str(r[1]))}</td><td>{html.escape(str(r[2]))}</td></tr>"
            for r in rows
        )
        return PAGE.format(body=f"<h3>Results for: {html.escape(q)}</h3><table border=1>{body}</table>")

    @app.get("/greet", response_class=HTMLResponse)
    async def greet(name: str = "guest"):
        if state.vulns.get("xss"):
            return HTMLResponse(PAGE.format(body=f"<p>Hello, {name}!</p>"))
        resp = HTMLResponse(PAGE.format(body=f"<p>Hello, {html.escape(name)}!</p>"))
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        return resp

    @app.get("/api/profile/{uid}")
    async def profile(uid: int, request: Request):
        session_uid = 2  # every visitor is the "guest" account in this scenario
        if not state.vulns.get("idor") and uid != session_uid:
            return JSONResponse({"error": "forbidden"}, 403)
        row = state.db.execute("SELECT id, username, email, role, note FROM users WHERE id = ?", (uid,)).fetchone()
        if not row:
            return JSONResponse({"error": "not found"}, 404)
        return dict(zip(["id", "username", "email", "role", "note"], row))

    @app.get("/.env", response_class=PlainTextResponse)
    async def env_file():
        if not state.vulns.get("env_leak"):
            return PlainTextResponse("Not Found", 404)
        return (
            "APP_ENV=staging\nDEBUG=true\nDB_HOST=10.66.0.20\n"
            f"PAYMENT_API_KEY={state.flags.get('env_leak', 'n/a')}\n"
        )

    @app.get("/backup/config.bak", response_class=PlainTextResponse)
    async def backup():
        if not state.vulns.get("backup"):
            return PlainTextResponse("Not Found", 404)
        return (
            "# old config - DO NOT DEPLOY\n[database]\nhost = 10.66.0.20\nuser = app\n"
            f"password = {state.flags.get('backup', 'n/a')}\n"
        )

    @app.get("/backup/", response_class=HTMLResponse)
    async def backup_index():
        if not state.vulns.get("backup"):
            return HTMLResponse("Forbidden", 403)
        return PAGE.format(body='<pre>Index of /backup/\n<a href="/backup/config.bak">config.bak</a></pre>')

    return app
