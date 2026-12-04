"""Shared endpoints: lab state, events, rounds, missions, chat, evidence, terminal, reports."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import delete, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_db
from ..hub import hub
from ..lab import terminal
from ..lab.engine import ActionError, engine, event_dict, iso
from ..lab.reports import report_markdown
from ..models import ChatMessage, Event, Evidence, Mission, Round, ScoreEntry, User
from ..schemas import EvidenceIn, RoundStartIn, TerminalIn, level_for, user_dict
from ..security import audit, current_user, require_roles

router = APIRouter(prefix="/api", tags=["lab"])


def visible_filter(role: str):
    if role == "admin" or not hub.fog_of_war:
        return True
    return or_(Event.visibility == "all", Event.visibility == role)


async def round_scores(db, rid):
    if not rid:
        return {"red": 0, "blue": 0}
    rnd = await db.get(Round, rid)
    return {"red": rnd.red_score, "blue": rnd.blue_score}


@router.get("/lab/state")
async def lab_state(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    snap = engine.snapshot(user.role)
    snap["scores"] = await round_scores(db, engine.state.get("round_id"))
    if snap["round"]:
        rnd = await db.get(Round, snap["round"]["id"])
        names = {}
        for team, uid in (("red", rnd.red_user_id), ("blue", rnd.blue_user_id)):
            u = await db.get(User, uid) if uid else None
            names[team] = u.display_name if u else None
        snap["round"]["players"] = names
    snap["security_score"] = await engine.security_score()
    snap["server_time"] = iso(datetime.now(timezone.utc))
    return snap


@router.get("/lab/events")
async def events(team: str | None = None, round_id: int | None = None, limit: int = Query(200, le=1000),
                 user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    q = select(Event).order_by(Event.id.desc()).limit(limit)
    vf = visible_filter(user.role)
    if vf is not True:
        q = q.where(vf)
    if team:
        q = q.where(Event.team == team)
    if round_id:
        q = q.where(Event.round_id == round_id)
    rows = (await db.execute(q)).scalars().all()
    names = {u.id: u.display_name for u in (await db.execute(select(User))).scalars().all()}
    return [event_dict(e, names.get(e.actor_id)) for e in rows]


@router.get("/lab/stats")
async def stats(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    """Activity per minute (last 30 min) for dashboard charts."""
    since = datetime.now(timezone.utc) - timedelta(minutes=30)
    q = select(Event.ts, Event.team).where(Event.ts >= since)
    vf = visible_filter(user.role)
    if vf is not True:
        q = q.where(vf)
    buckets: dict[str, dict] = {}
    for i in range(30, -1, -1):
        t = (datetime.now(timezone.utc) - timedelta(minutes=i)).strftime("%H:%M")
        buckets[t] = {"t": t, "red": 0, "blue": 0, "lab": 0, "system": 0}
    for ts, team in (await db.execute(q)).all():
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        key = ts.strftime("%H:%M")
        if key in buckets:
            buckets[key][team] = buckets[key].get(team, 0) + 1
    rid = engine.state.get("round_id")
    timeline = []
    if rid:
        rnd = await db.get(Round, rid)
        red = blue = 0
        timeline.append({"t": iso(rnd.started_at), "red": 0, "blue": 0})
        for s in (await db.execute(select(ScoreEntry).where(ScoreEntry.round_id == rid).order_by(ScoreEntry.ts))).scalars():
            red += s.points if s.team == "red" else 0
            blue += s.points if s.team == "blue" else 0
            timeline.append({"t": iso(s.ts), "red": red, "blue": blue, "reason": s.reason})
    return {"activity": list(buckets.values()), "score_timeline": timeline}


@router.post("/lab/round/start")
async def start_round(body: RoundStartIn, request: Request, user: User = Depends(current_user)):
    try:
        rid = await engine.start_round(user, body.difficulty, body.minutes)
    except ActionError as exc:
        raise HTTPException(409, str(exc))
    await audit(user, "round.start", request, round_id=rid, difficulty=body.difficulty)
    return {"round_id": rid}


@router.post("/lab/round/stop")
async def stop_round(request: Request, user: User = Depends(current_user)):
    res = await engine.end_round(f"остановлено: {user.display_name}", user)
    if not res:
        raise HTTPException(409, "Игра не идёт")
    await audit(user, "round.stop", request, **res)
    return res


@router.get("/lab/missions")
async def missions(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    rid = engine.state.get("round_id")
    if not rid:
        return []
    q = select(Mission).where(Mission.round_id == rid).order_by(Mission.id)
    if user.role != "admin":
        q = q.where(Mission.team == user.role)
    return [{"id": m.id, "team": m.team, "key": m.key, "title": m.title, "description": m.description,
             "difficulty": m.difficulty, "points": m.points, "status": m.status, "completed_at": iso(m.completed_at)}
            for m in (await db.execute(q)).scalars()]


@router.get("/lab/leaderboard")
async def leaderboard(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    users = (await db.execute(select(User).where(User.role != "admin", User.is_active.is_(True))
                              .order_by(User.rating.desc(), User.xp.desc()))).scalars().all()
    return [user_dict(u) for u in users]


@router.get("/lab/rounds")
async def rounds(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(Round).order_by(Round.id.desc()).limit(50))).scalars().all()
    return [{"id": r.id, "status": r.status, "difficulty": r.difficulty, "started_at": iso(r.started_at),
             "ended_at": iso(r.ended_at), "red_score": r.red_score, "blue_score": r.blue_score, "winner": r.winner,
             "has_report": r.report is not None} for r in rows]


# ------------------------------------------------------------------ reports
@router.get("/reports/{round_id}")
async def report(round_id: int, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    rnd = await db.get(Round, round_id)
    if not rnd or not rnd.report:
        raise HTTPException(404, "Отчёт недоступен (игра ещё идёт или не найдена)")
    return rnd.report


@router.get("/reports/{round_id}/download")
async def report_download(round_id: int, fmt: str = Query("md", pattern="^(md|json)$"),
                          user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    rnd = await db.get(Round, round_id)
    if not rnd or not rnd.report:
        raise HTTPException(404, "Отчёт недоступен")
    if fmt == "json":
        import json

        return PlainTextResponse(json.dumps(rnd.report, indent=2), media_type="application/json",
                                 headers={"Content-Disposition": f'attachment; filename="cyberlab-round-{round_id}.json"'})
    return PlainTextResponse(report_markdown(rnd.report), media_type="text/markdown",
                             headers={"Content-Disposition": f'attachment; filename="cyberlab-round-{round_id}.md"'})


# ------------------------------------------------------------------ chat
@router.get("/chat/{channel}")
async def chat_history(channel: str, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    if channel not in ("all", "red", "blue"):
        raise HTTPException(404, "Неизвестный канал")
    if channel != "all" and user.role not in (channel, "admin"):
        raise HTTPException(403, "Это канал другой команды")
    rows = (await db.execute(select(ChatMessage).where(ChatMessage.channel == channel)
                             .order_by(ChatMessage.id.desc()).limit(200))).scalars().all()
    return [chat_dict(m) for m in reversed(rows)]


def chat_dict(m: ChatMessage) -> dict:
    return {"id": m.id, "channel": m.channel, "user_id": m.user_id, "username": m.username, "role": m.role,
            "text": m.text, "ts": iso(m.ts)}


# ------------------------------------------------------------------ evidence locker
@router.get("/evidence")
async def evidence_list(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    q = select(Evidence).order_by(Evidence.id.desc()).limit(300)
    if user.role != "admin":
        q = q.where(Evidence.team == user.role)
    return [{"id": e.id, "title": e.title, "source": e.source, "content": e.content, "team": e.team,
             "round_id": e.round_id, "created_at": iso(e.created_at)} for e in (await db.execute(q)).scalars()]


@router.post("/evidence")
async def evidence_add(body: EvidenceIn, user: User = Depends(require_roles("red", "blue")),
                       db: AsyncSession = Depends(get_db)):
    e = Evidence(round_id=engine.state.get("round_id"), user_id=user.id, team=user.role, title=body.title,
                 source=body.source, content=body.content)
    db.add(e)
    await db.commit()
    if user.role == "red" and engine.state.get("round_id"):
        engine._stat("evidence")
        await engine.save_state()
        await engine.check_missions()
    await engine.emit(user.role, "evidence", f"Evidence collected: {body.title}", visibility=user.role, actor=user)
    return {"id": e.id}


@router.delete("/evidence/{eid}")
async def evidence_delete(eid: int, user: User = Depends(require_roles("red", "blue", "admin")),
                          db: AsyncSession = Depends(get_db)):
    e = await db.get(Evidence, eid)
    if not e or (user.role != "admin" and e.team != user.role):
        raise HTTPException(404, "Не найдено")
    await db.execute(delete(Evidence).where(Evidence.id == eid))
    await db.commit()
    return {"ok": True}


# ------------------------------------------------------------------ terminal
@router.post("/terminal")
async def term(body: TerminalIn, request: Request, user: User = Depends(current_user)):
    out = await terminal.run(user, body.command)
    await audit(user, "terminal.command", request, command=body.command[:200])
    return {"output": out}


@router.get("/players/{uid}")
async def player(uid: int, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    u = await db.get(User, uid)
    if not u:
        raise HTTPException(404)
    return user_dict(u) | {"level": level_for(u.xp)}
