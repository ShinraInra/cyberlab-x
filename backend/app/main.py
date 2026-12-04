"""CYBERLAB X backend entry point."""
from __future__ import annotations

import hmac
import ipaddress
import json
import logging
from contextlib import asynccontextmanager

import jwt
from fastapi import FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from labsvc.topology import LAB_SUBNET

from .config import get_settings
from .db import SessionLocal, init_db
from .health import check_db
from .hub import Client, hub
from .lab.engine import engine, iso
from .models import ChatMessage
from .game.ai_opponent import ai_controller
from .routers import admin, auth, blue, game, lab, progress, red, teacher, tournaments
from .routers.lab import chat_dict
from .security import audit, user_from_token
from .seed import seed_users

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("cyberlab")
logging.getLogger("httpx").setLevel(logging.WARNING)
settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    await seed_users()
    await engine.startup()
    engine.end_hooks += [ai_controller.on_round_end, game.on_round_end, tournaments.on_round_end]
    await ai_controller.start_for_round()  # resume the AI opponent of a game that was running before a restart
    log.info("CYBERLAB X backend ready (lab mode: %s)", settings.lab_mode)
    yield
    ai_controller.stop()
    await engine.shutdown()


app = FastAPI(title="CYBERLAB X API", version="1.0.0", lifespan=lifespan,
              docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None)

if settings.cors_origins:
    app.add_middleware(CORSMiddleware, allow_origins=[o.strip() for o in settings.cors_origins.split(",") if o.strip()],
                       allow_credentials=False, allow_methods=["*"], allow_headers=["Authorization", "Content-Type"])


@app.middleware("http")
async def security_headers_and_audit(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    path = request.url.path
    if (request.method in ("POST", "PUT", "PATCH", "DELETE") and path.startswith("/api/")
            and not path.startswith(("/api/internal", "/api/auth/login", "/api/terminal"))):
        uid = None
        auth_h = request.headers.get("authorization", "")
        if auth_h.startswith("Bearer "):
            try:
                uid = int(jwt.decode(auth_h[7:], settings.jwt_secret, algorithms=["HS256"])["sub"])
            except Exception:
                uid = None
        from .models import AuditLog

        async with SessionLocal() as db:
            db.add(AuditLog(user_id=uid, action=f"{request.method} {path}"[:60],
                            ip=request.headers.get("x-real-ip") or (request.client.host if request.client else ""),
                            success=response.status_code < 400, details={"status": response.status_code}))
            await db.commit()
    return response


@app.exception_handler(Exception)
async def unhandled(request: Request, exc: Exception):
    log.exception("unhandled error on %s", request.url.path)
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


for r in (auth.router, lab.router, red.router, blue.router, admin.router, game.router, progress.router,
          teacher.router, tournaments.router):
    app.include_router(r)


@app.get("/api/health")
async def health():
    db = await check_db()
    online = sum(1 for h in engine.node_health.values() if h.get("online"))
    return {"status": "ok" if db["ok"] else "degraded", "database": db["ok"], "lab_nodes_online": online,
            "lab_nodes_total": len(engine.node_health), "lab_mode": settings.lab_mode, "clients": len(hub)}


@app.post("/api/internal/lab-events")
async def lab_events(request: Request, x_lab_token: str | None = Header(None)):
    """Telemetry from the mon-01 collector. Token protected and (docker) restricted to the lab subnet.
    nginx does not proxy /api/internal, so it is unreachable from the player network."""
    if not x_lab_token or not hmac.compare_digest(x_lab_token, settings.lab_control_token):
        raise HTTPException(401, "неверный токен лаборатории")
    if settings.lab_mode == "docker":
        src = ipaddress.ip_address(request.client.host)
        if src not in ipaddress.ip_network(LAB_SUBNET):
            raise HTTPException(403, "телеметрия принимается только из сети лаборатории")
    payload = await request.json()
    n = await engine.ingest_lab_events(payload.get("events", []))
    return {"ok": True, "stored": n}


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    token = ws.query_params.get("token", "")
    async with SessionLocal() as db:
        user = await user_from_token(token, db)
    if not user:
        await ws.close(code=4401)
        return
    await ws.accept()
    client = Client(ws=ws, user_id=user.id, username=user.username, display_name=user.display_name, role=user.role)
    await hub.add(client)
    await audit(user, "ws.connect")
    await hub.send(client, {"type": "hello", "user": user.username, "role": user.role, "players": hub.presence()})
    try:
        while True:
            raw = await ws.receive_text()
            if len(raw) > 4000:
                continue
            try:
                msg = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if msg.get("type") == "ping":
                await hub.send(client, {"type": "pong", "ts": msg.get("ts")})
            elif msg.get("type") == "chat":
                channel = msg.get("channel", "all")
                text = str(msg.get("text", "")).strip()[:1000]
                if not text or channel not in ("all", "red", "blue"):
                    continue
                if channel != "all" and client.role not in (channel, "admin"):
                    continue
                async with SessionLocal() as db:
                    m = ChatMessage(channel=channel, user_id=user.id, username=user.display_name, role=user.role, text=text)
                    db.add(m)
                    await db.commit()
                    payload = chat_dict(m)
                await hub.broadcast({"type": "chat", "message": payload}, channel, strict=True)
    except WebSocketDisconnect:
        pass
    except Exception:
        log.exception("websocket error")
    finally:
        await hub.remove(client)
