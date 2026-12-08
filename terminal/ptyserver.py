"""Real in-browser terminal for the attacker / defender box.

A WebSocket endpoint that spawns a genuine PTY running a real shell, so the
player types real commands and runs real utilities (python3, curl, nmap, …).
The browser side is xterm.js. Isolation is the container's job, NOT this
process: run this ONLY inside the dedicated attacker/defender container, which
is on the isolated lab network with no internet egress and tight resource
limits. Never run it in the backend container (that one can reach the database).

Protocol (one WebSocket):
  client -> server : raw keystrokes as text, OR a JSON control frame
                     {"type":"resize","cols":120,"rows":32}
  server -> client : raw terminal output as text

Auth: a shared token in the query string (?token=...) must match TERM_TOKEN,
so a stray browser tab on the LAN cannot open a shell. One shell per socket;
it dies with the socket.
"""
from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import struct

IS_WIN = os.name == "nt"
if not IS_WIN:
    import fcntl
    import pty
    import termios

from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles

def _default_shell() -> str:
    if not IS_WIN:
        return "/bin/bash"
    # Windows local mode: prefer Git Bash (grep, sed, awk, tar, sha256sum, curl, nano), else PowerShell
    for c in (os.environ.get("ProgramFiles", r"C:\Program Files") + r"\Git\bin\bash.exe",
              os.environ.get("LOCALAPPDATA", "") + r"\Programs\Git\bin\bash.exe"):
        if c and os.path.exists(c):
            return c
    return shutil.which("powershell.exe") or "powershell.exe"


SHELL = os.environ.get("TERM_SHELL") or _default_shell()
LOCAL_MODE = os.environ.get("LOCAL_MODE") == "1"     # no Docker: the target is 127.0.0.1:8070, not hospital:8070
HOSPITAL_URL = os.environ.get("HOSPITAL_URL", "")        # e.g. http://10.66.0.11:8070
ARENA_HTML = (Path(__file__).parent / "arena.html").read_text()
WORKDIR = os.environ.get("TERM_WORKDIR", os.path.expanduser("~"))
TOKEN = os.environ.get("TERM_TOKEN", "")
BANNER = os.environ.get("TERM_BANNER", "CYBERLAB X — рабочая станция. Изолированная сеть, без интернета.\r\n")

from .learn import router as learn_router, setup_artifacts  # noqa: E402
from .career import router as career_router  # noqa: E402
from .warroom import router as warroom_router  # noqa: E402
from .investigate import router as inv_router  # noqa: E402
from .champ import router as champ_router  # noqa: E402
from .soc import router as soc_router  # noqa: E402
from .redblue import router as rb_router  # noqa: E402
from .dlp import router as dlp_router  # noqa: E402
from .owasp import router as owasp_router  # noqa: E402

app = FastAPI(title="CYBERLAB X terminal")
app.mount("/img", StaticFiles(directory=str(Path(__file__).parent / "static" / "img")), name="img")
app.mount("/vendor", StaticFiles(directory=str(Path(__file__).parent / "vendor")), name="vendor")
app.include_router(learn_router)
app.include_router(career_router)
app.include_router(warroom_router)
app.include_router(inv_router)
app.include_router(champ_router)
app.include_router(soc_router)
app.include_router(rb_router)
app.include_router(dlp_router)
app.include_router(owasp_router)
LEARN_HTML = (Path(__file__).parent / "learn.html").read_text()
CAREER_HTML = (Path(__file__).parent / "career.html").read_text()
WARROOM_HTML = (Path(__file__).parent / "warroom.html").read_text()
INVESTIGATE_HTML = (Path(__file__).parent / "investigate.html").read_text()
CHAMP_HTML = (Path(__file__).parent / "championship.html").read_text()
SOC_HTML = (Path(__file__).parent / "soc.html").read_text()
CHAMP_MAT_HTML = (Path(__file__).parent / "champ_materials.html").read_text()
RB_HTML = (Path(__file__).parent / "redblue.html").read_text()
DLP_HTML = (Path(__file__).parent / "dlp.html").read_text()
OWASP_HTML = (Path(__file__).parent / "owasp.html").read_text()


@app.on_event("startup")
def _startup():
    setup_artifacts()


@app.get("/healthz")
def healthz():
    return {"status": "ok", "shell": SHELL}


NAV_ITEMS = [("/", "Главная"), ("/championship", "🏆 Чемпионат"), ("/redblue", "⚔ Red vs Blue"), ("/owasp", "🎯 OWASP CTF"), ("/dlp-module", "🛡 Защита от ВУ (DLP)"),
             ("/soc-shift", "🎧 SOC-смена"), ("/investigate", "🔎 Расследования"), ("/warroom", "🚨 War Room"),
             ("/career", "🎓 Карьера"), ("/arena", "Быстрая практика")]
NAV = ("<style>html{margin-top:40px!important;height:calc(100% - 40px)!important}"
       "#cxnav{position:fixed;top:0;left:0;right:0;height:40px;z-index:9999;display:flex;align-items:center;gap:2px;"
       "padding:0 10px;background:#05070b;border-bottom:1px solid #1f2b3b;font:600 13px system-ui,Arial;overflow-x:auto;white-space:nowrap}"
       "#cxnav b{color:#e0b341;letter-spacing:.12em;margin-right:12px;font-size:12px}"
       "#cxnav a{color:#9fb0c3;text-decoration:none;padding:6px 10px;border-radius:7px}#cxnav a:hover{color:#fff;background:#121a26}"
       "#cxnav a.on{color:#fff;background:#18263a;box-shadow:inset 0 -2px #e0b341}"
       "@media print{#cxnav{display:none}html{margin-top:0!important}}</style>"
       "<nav id=\"cxnav\"><b>CYBERLAB X · WORLDSKILLS</b>"
       + "".join(f'<a href="{h}">{t}</a>' for h, t in NAV_ITEMS)
       + "</nav><script>(function(){var p=location.pathname;document.querySelectorAll('#cxnav a').forEach(function(a){"
         "var h=a.getAttribute('href');if(h===p||(h!=='/'&&p.indexOf(h)===0))a.className='on'})})();</script>")


def _inject(html: str) -> str:
    cfg = json.dumps({"token": TOKEN, "hospital": HOSPITAL_URL})
    html = html.replace("<!-- ARENA_CONFIG -->", f"<script>window.__ARENA__={cfg};</script>")
    if LOCAL_MODE:
        html = html.replace("hospital:8070", "127.0.0.1:8070").replace("10.66.0.11:8070", "127.0.0.1:8070")
    i = html.find("<body")
    if i >= 0:
        j = html.find(">", i) + 1
        html = html[:j] + NAV + html[j:]
    return html


@app.get("/", response_class=HTMLResponse)
def hub():
    return HTMLResponse(_inject(LEARN_HTML))


@app.get("/career", response_class=HTMLResponse)
def career_page():
    return HTMLResponse(_inject(CAREER_HTML))


@app.get("/warroom", response_class=HTMLResponse)
def warroom_page():
    return HTMLResponse(_inject(WARROOM_HTML))


@app.get("/investigate", response_class=HTMLResponse)
async def investigate_page():
    return HTMLResponse(_inject(INVESTIGATE_HTML))


@app.get("/championship", response_class=HTMLResponse)
async def championship_page():
    return HTMLResponse(_inject(CHAMP_HTML))


@app.get("/championship/materials", response_class=HTMLResponse)
async def champ_materials_page():
    return HTMLResponse(_inject(CHAMP_MAT_HTML))


@app.get("/owasp", response_class=HTMLResponse)
async def owasp_page():
    return HTMLResponse(_inject(OWASP_HTML))


@app.get("/dlp-module", response_class=HTMLResponse)
async def dlp_page():
    return HTMLResponse(_inject(DLP_HTML))


@app.get("/redblue", response_class=HTMLResponse)
async def redblue_page():
    return HTMLResponse(_inject(RB_HTML))


@app.get("/soc-shift", response_class=HTMLResponse)
async def soc_page():
    return HTMLResponse(_inject(SOC_HTML))


@app.get("/arena", response_class=HTMLResponse)
def arena():
    return HTMLResponse(_inject(ARENA_HTML))


def _set_winsize(fd: int, rows: int, cols: int) -> None:
    try:
        fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))
    except Exception:
        pass


@app.websocket("/term")
async def term(ws: WebSocket):
    await ws.accept()
    if TOKEN and ws.query_params.get("token") != TOKEN:
        await ws.close(code=4401)
        return

    if IS_WIN:
        await _term_windows(ws)
        return

    pid, fd = pty.fork()
    if pid == 0:  # child -> become the shell
        try:
            os.chdir(WORKDIR)
        except Exception:
            pass
        env = {
            "TERM": "xterm-256color", "HOME": WORKDIR, "LANG": "C.UTF-8",
            "PATH": WORKDIR + "/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "PS1": r"\[\e[32m\]attacker\[\e[0m\]:\w\$ ",
        }
        os.execvpe(SHELL, [SHELL, "--norc", "-i"], env)
        os._exit(1)

    # parent: relay master fd <-> websocket
    _set_winsize(fd, 32, 100)
    loop = asyncio.get_event_loop()
    if BANNER:
        try:
            await ws.send_text(BANNER)
        except Exception:
            pass

    async def pump_shell_to_ws():
        try:
            while True:
                data = await loop.run_in_executor(None, _read, fd)
                if not data:
                    break
                await ws.send_text(data.decode("utf-8", "replace"))
        except Exception:
            pass
        finally:
            with _suppress():
                await ws.close()

    def _read(fd_: int) -> bytes:
        try:
            return os.read(fd_, 65536)
        except OSError:
            return b""

    reader = asyncio.create_task(pump_shell_to_ws())
    try:
        while True:
            msg = await ws.receive_text()
            if msg.startswith("{") and '"type"' in msg:
                try:
                    ctl = json.loads(msg)
                    if ctl.get("type") == "resize":
                        _set_winsize(fd, int(ctl.get("rows", 32)), int(ctl.get("cols", 100)))
                        continue
                except Exception:
                    pass
            os.write(fd, msg.encode("utf-8"))
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        reader.cancel()
        with _suppress():
            os.close(fd)
        with _suppress():
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)


async def _term_windows(ws: WebSocket):
    """Windows local mode: a ConPTY shell via pywinpty (Git Bash if installed, else PowerShell)."""
    try:
        from winpty import PtyProcess
    except ImportError:
        await ws.send_text("Нет модуля pywinpty: запустите start-local.ps1 заново (он его установит).\r\n")
        await ws.close()
        return
    env = dict(os.environ)
    env.update({"HOME": WORKDIR, "TERM": "xterm-256color", "LANG": "C.UTF-8", "CHERE_INVOKING": "1",
                "PS1": r"\[\e[32m\]player\[\e[0m\]:\w\$ "})
    argv = [SHELL, "--login", "-i"] if SHELL.lower().endswith("bash.exe") else [SHELL, "-NoLogo"]
    proc = PtyProcess.spawn(argv, cwd=WORKDIR, env=env, dimensions=(32, 100))
    loop = asyncio.get_event_loop()
    if BANNER:
        with _suppress():
            await ws.send_text(BANNER)

    def _rd():
        try:
            return proc.read(65536)
        except Exception:
            return ""

    async def pump():
        try:
            while True:
                data = await loop.run_in_executor(None, _rd)
                if not data:
                    if not proc.isalive():
                        break
                    await asyncio.sleep(0.02)
                    continue
                await ws.send_text(data)
        except Exception:
            pass
        finally:
            with _suppress():
                await ws.close()

    reader = asyncio.create_task(pump())
    try:
        while True:
            msg = await ws.receive_text()
            if msg.startswith("{") and '"type"' in msg:
                try:
                    ctl = json.loads(msg)
                    if ctl.get("type") == "resize":
                        proc.setwinsize(int(ctl.get("rows", 32)), int(ctl.get("cols", 100)))
                        continue
                except Exception:
                    pass
            proc.write(msg)
    except Exception:
        pass
    finally:
        reader.cancel()
        with _suppress():
            proc.terminate(force=True)


class _suppress:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return True


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "8090")), log_level="warning")
