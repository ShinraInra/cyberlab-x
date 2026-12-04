from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_db
from ..hub import hub
from ..lab import leak
from ..lab.engine import ActionError, GatewayBlocked, alert_dict, engine, iso, lablog_dict
from ..models import Alert, Incident, LabLog, User
from ..schemas import (AckIn, BlockIn, FirewallIn, IncidentIn, IncidentPatch, NodeIn, RemediateIn, RuleIn, ServiceIn,
                       ToggleIn)
from ..security import require_roles

router = APIRouter(prefix="/api/blue", tags=["blue"])
BLUE = require_roles("blue")
BLUE_READ = require_roles("blue", "admin")


async def guarded(coro):
    try:
        return await coro
    except (ActionError, GatewayBlocked) as exc:
        raise HTTPException(400, str(exc))


@router.get("/alerts")
async def alerts(status: str | None = None, limit: int = Query(200, le=1000), current_round: bool = False,
                 user: User = Depends(BLUE_READ), db: AsyncSession = Depends(get_db)):
    q = select(Alert).order_by(Alert.id.desc()).limit(limit)
    if status:
        q = q.where(Alert.status == status)
    if current_round and engine.state.get("round_id"):
        q = q.where(Alert.round_id == engine.state["round_id"])
    return [alert_dict(a) for a in (await db.execute(q)).scalars()]


@router.post("/alerts/{alert_id}/ack")
async def ack(alert_id: int, body: AckIn, user: User = Depends(BLUE)):
    return await guarded(engine.ack_alert(user, alert_id, body.status))


@router.get("/logs")
async def logs(node: str | None = None, type: str | None = None, q: str | None = Query(None, max_length=100),
               honeypot: bool = False, limit: int = Query(300, le=2000), user: User = Depends(BLUE_READ),
               db: AsyncSession = Depends(get_db)):
    stmt = select(LabLog).order_by(LabLog.id.desc()).limit(limit)
    if honeypot:
        stmt = stmt.where(LabLog.node == "hp-01")
    elif node:
        stmt = stmt.where(LabLog.node == node)
    if type:
        stmt = stmt.where(LabLog.type == type)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(LabLog.summary.ilike(like), LabLog.src.ilike(like)))
    return [lablog_dict(r) for r in (await db.execute(stmt)).scalars()]


@router.post("/audit")
async def audit_node(body: NodeIn, user: User = Depends(BLUE)):
    return await guarded(engine.audit_node(user, body.node))


@router.post("/remediate")
async def remediate(body: RemediateIn, user: User = Depends(BLUE)):
    return await guarded(engine.remediate(user, body.action))


@router.get("/firewall")
async def fw_list(user: User = Depends(BLUE_READ)):
    return {"rules": engine.state.get("firewall", []), "waf": bool(engine.state.get("waf")),
            "attacker_blocked_until": engine.state.get("attacker_blocked_until", 0),
            "block_cooldown_until": engine.state.get("block_cooldown_until", 0)}


@router.post("/firewall")
async def fw_add(body: FirewallIn, user: User = Depends(BLUE)):
    return await guarded(engine.firewall_add(user, body.node, body.port))


@router.delete("/firewall/{rule_id}")
async def fw_del(rule_id: int, user: User = Depends(BLUE)):
    await guarded(engine.firewall_remove(user, rule_id))
    return {"ok": True}


@router.post("/service")
async def service(body: ServiceIn, user: User = Depends(BLUE)):
    return await guarded(engine.set_service(user, body.node, body.port, body.enabled))


@router.post("/rules")
async def rules(body: RuleIn, user: User = Depends(BLUE)):
    await guarded(engine.set_rule(user, body.rule, body.enabled))
    return {"ok": True}


@router.post("/waf")
async def waf(body: ToggleIn, user: User = Depends(BLUE)):
    await guarded(engine.set_waf(user, body.enabled))
    return {"ok": True}


@router.post("/block")
async def block(body: BlockIn, user: User = Depends(BLUE)):
    return await guarded(engine.block_attacker(user, body.alert_id))


@router.post("/leak-scan")
async def leak_scan(user: User = Depends(BLUE)):
    results = await leak.scan(engine.gateway)
    if engine.state.get("round_id"):
        engine._stat("leakscan")
        for item in results:
            if item.get("reveals") and item["reveals"] in engine.state.get("vulns", {}):
                await engine._blue_identify(item["reveals"], user, "data-leak investigation")
        await engine.save_state()
        await engine.check_missions()
    exposed = sum(1 for r in results if r["secrets"])
    await engine.emit("blue", "leak_scan", f"Data-leak investigation: {exposed} exposed location(s) with secrets",
                      visibility="blue", actor=user, severity="high" if exposed else "info")
    return {"results": results}


@router.get("/incidents")
async def incidents(user: User = Depends(BLUE_READ), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(Incident).order_by(Incident.id.desc()).limit(100))).scalars().all()
    return [{"id": i.id, "round_id": i.round_id, "title": i.title, "severity": i.severity, "status": i.status,
             "alert_ids": i.alert_ids, "notes": i.notes, "created_at": iso(i.created_at)} for i in rows]


@router.post("/incidents")
async def incident_create(body: IncidentIn, user: User = Depends(BLUE), db: AsyncSession = Depends(get_db)):
    inc = Incident(round_id=engine.state.get("round_id"), title=body.title, severity=body.severity,
                   alert_ids=body.alert_ids[:100], notes=body.notes, created_by=user.id)
    db.add(inc)
    await db.commit()
    if body.alert_ids and engine.state.get("round_id"):
        await engine.incident_created()
    await engine.emit("blue", "incident", f"Incident opened: {body.title} ({body.severity})", visibility="blue",
                      actor=user, severity=body.severity)
    return {"id": inc.id}


@router.patch("/incidents/{iid}")
async def incident_patch(iid: int, body: IncidentPatch, user: User = Depends(BLUE), db: AsyncSession = Depends(get_db)):
    inc = await db.get(Incident, iid)
    if not inc:
        raise HTTPException(404, "Не найдено")
    if body.status:
        inc.status = body.status
    if body.notes is not None:
        inc.notes = body.notes
    await db.commit()
    await engine.emit("blue", "incident", f"Incident #{iid} -> {inc.status}", visibility="blue", actor=user)
    return {"ok": True}


@router.get("/security-score")
async def security_score(user: User = Depends(BLUE_READ)):
    return {"score": await engine.security_score(), "online_players": len(hub.presence())}
