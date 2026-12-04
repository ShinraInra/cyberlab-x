from __future__ import annotations

import asyncio

import httpx
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_db
from ..lab import zap
from ..lab.engine import ActionError, GatewayBlocked, engine, iso
from ..lab.scenarios import CATEGORIES
from ..models import Finding, User
from ..schemas import BannerIn, FindingIn, LoginTestIn, NodeIn, ScanIn, WebIn
from ..security import require_roles

router = APIRouter(prefix="/api/red", tags=["red"])
RED = require_roles("red")
RED_READ = require_roles("red", "admin")


async def guarded(coro):
    try:
        return await coro
    except (ActionError, GatewayBlocked) as exc:
        raise HTTPException(400, str(exc))
    except (OSError, asyncio.TimeoutError, httpx.HTTPError) as exc:
        raise HTTPException(502, f"ошибка связи с лабораторией: {type(exc).__name__} {exc}")


@router.post("/discover")
async def discover(user: User = Depends(RED)):
    return {"hosts": await guarded(engine.red_discover(user))}


@router.post("/scan")
async def scan(body: ScanIn, user: User = Depends(RED)):
    return await guarded(engine.red_scan(user, body.node, body.nmap))


@router.post("/banner")
async def banner(body: BannerIn, user: User = Depends(RED)):
    out = await guarded(engine.gateway.tcp_exchange(body.node, body.port, [], "red"))
    await engine.emit("red", "banner", f"Banner grab {body.node}:{body.port}", visibility="red", node=body.node, actor=user)
    return {"banner": out}


@router.post("/web")
async def web(body: WebIn, user: User = Depends(RED)):
    port = 80 if body.node == "web-01" else 8080
    return await guarded(engine.red_web(user, body.node, port, body.path, body.params))


@router.post("/login-test")
async def login_test(body: LoginTestIn, user: User = Depends(RED)):
    return await guarded(engine.red_service_login(user, body.node, body.service, body.username, body.password))


@router.post("/analyze")
async def analyze(body: NodeIn, user: User = Depends(RED)):
    return {"checks": await guarded(engine.red_config_analysis(user, body.node))}


@router.get("/categories")
async def categories(user: User = Depends(RED_READ)):
    return CATEGORIES


@router.get("/findings")
async def findings(user: User = Depends(RED_READ), db: AsyncSession = Depends(get_db)):
    q = select(Finding).order_by(Finding.id.desc()).limit(200)
    rid = engine.state.get("round_id")
    if rid:
        q = q.where(Finding.round_id == rid)
    return [{"id": f.id, "round_id": f.round_id, "node": f.node, "category": f.category, "evidence": f.evidence[:500],
             "status": f.status, "points": f.points, "message": f.message, "created_at": iso(f.created_at)}
            for f in (await db.execute(q)).scalars()]


@router.post("/findings")
async def submit(body: FindingIn, user: User = Depends(RED)):
    if body.category not in CATEGORIES:
        raise HTTPException(400, f"категория должна быть одной из {CATEGORIES}")
    return await guarded(engine.submit_finding(user, body.node, body.category, body.evidence))


@router.get("/zap/status")
async def zap_status(user: User = Depends(RED_READ)):
    return await zap.status()


@router.post("/zap/scan")
async def zap_scan(user: User = Depends(RED)):
    if not zap.enabled():
        raise HTTPException(400, "OWASP ZAP не настроен (профиль compose 'zap')")
    res = await guarded(zap.start_scan())
    await engine.emit("red", "zap", "OWASP ZAP spider + active scan started against web-01", visibility="red",
                      node="web-01", actor=user)
    return res


@router.get("/zap/scan/{scan_id}")
async def zap_progress(scan_id: str, user: User = Depends(RED_READ)):
    if not scan_id.isdigit():
        raise HTTPException(400, "неверный номер сканирования")
    return await guarded(zap.progress(scan_id))
