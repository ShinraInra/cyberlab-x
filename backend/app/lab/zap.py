"""OWASP ZAP integration (optional, compose profile "zap").

ZAP runs inside the isolated lab network. The backend only ever asks it to
spider / actively scan the lab web server - the target is not user-controlled.
"""
from __future__ import annotations

import httpx

from ..config import get_settings
from labsvc.topology import NODES

settings = get_settings()
TARGET = f"http://{NODES['web-01']['ip']}/"


def enabled() -> bool:
    return bool(settings.zap_url and settings.zap_api_key)


async def _get(path: str, **params) -> dict:
    async with httpx.AsyncClient(timeout=15) as c:
        r = await c.get(f"{settings.zap_url}{path}", params={"apikey": settings.zap_api_key, **params})
        r.raise_for_status()
        return r.json()


async def status() -> dict:
    if not enabled():
        return {"enabled": False, "status": "not configured (start with: docker compose --profile zap up -d)"}
    try:
        v = await _get("/JSON/core/view/version/")
        return {"enabled": True, "status": "online", "version": v.get("version"), "target": TARGET}
    except Exception as exc:
        return {"enabled": True, "status": f"unreachable: {type(exc).__name__}"}


async def start_scan() -> dict:
    spider = await _get("/JSON/spider/action/scan/", url=TARGET, maxChildren="20", recurse="true")
    ascan = await _get("/JSON/ascan/action/scan/", url=TARGET, recurse="true")
    return {"spider_id": spider.get("scan"), "ascan_id": ascan.get("scan"), "target": TARGET}


async def progress(ascan_id: str) -> dict:
    st = await _get("/JSON/ascan/view/status/", scanId=ascan_id)
    alerts = await _get("/JSON/core/view/alerts/", baseurl=TARGET, start="0", count="200")
    out = [{"name": a.get("alert"), "risk": a.get("risk"), "url": a.get("url"), "param": a.get("param"),
            "evidence": (a.get("evidence") or "")[:200], "cwe": a.get("cweid")} for a in alerts.get("alerts", [])]
    return {"progress": int(st.get("status", 0)), "alerts": out}
