"""Component availability checks."""
from __future__ import annotations

import time

from sqlalchemy import text

from .config import get_settings
from .db import engine as db_engine
from .hub import hub
from .lab import zap
from .lab.engine import engine

settings = get_settings()


async def check_db() -> dict:
    t0 = time.time()
    try:
        async with db_engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        return {"ok": True, "latency_ms": round((time.time() - t0) * 1000, 1),
                "driver": db_engine.url.get_backend_name()}
    except Exception as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:200]}


async def full_health() -> dict:
    nodes = await engine.check_health()
    zap_status = await zap.status()
    return {
        "status": "ok",
        "components": {
            "api": {"ok": True},
            "database": await check_db(),
            "websocket": {"ok": True, "clients": len(hub), "players": hub.presence()},
            "lab_nodes": nodes,
            "lab_mode": settings.lab_mode,
            "nmap": {"ok": bool(engine.gateway.nmap_path), "path": engine.gateway.nmap_path},
            "zap": zap_status,
            "wazuh": {"enabled": bool(settings.wazuh_syslog),
                      "status": f"collector forwards JSON syslog to {settings.wazuh_syslog}" if settings.wazuh_syslog
                      else "not configured (optional profile 'wazuh')"},
        },
    }
