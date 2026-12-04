"""Battle Arena: game sessions (Cyber War / Player vs AI / CTF / Training), session restore,
CTF arena, Attack Replay, match results and the AI Security Assistant."""
from __future__ import annotations

import random
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_db
from ..game import assistant
from ..game.ai_opponent import LEVELS, ai_controller
from ..game import progress
from ..game.kb import VULN_KB
from ..game.results import build_replay, build_result, session_for_round
from ..hub import hub
from ..lab.engine import ActionError, engine, iso
from ..lab.scenarios import CATALOG, DIFF_MULT, SEV_POINTS
from ..models import CtfSubmission, GameSession, Round, User
from ..schemas import user_dict
from ..security import audit, create_token, current_user

router = APIRouter(prefix="/api/game", tags=["game"])

MODES = {
    "cyber_war": {"title": "CYBER WAR", "players": 2},
    "pvai": {"title": "PLAYER VS AI", "players": 1},
    "ctf": {"title": "CTF ARENA", "players": 1},
    "training": {"title": "TRAINING MODE", "players": 1},
    "daily": {"title": "ЗАДАНИЕ ДНЯ", "players": 1},
}
CTF_COUNT = {"easy": 3, "normal": 5, "hard": 6}
FLAG_KEYS = [k for k, v in CATALOG.items() if v["evidence"] == "flag"]


class SessionIn(BaseModel):
    mode: str = Field(pattern=r"^(cyber_war|pvai|ctf|training)$")
    side: str = Field("red", pattern=r"^(red|blue)$")
    ai_level: str = Field("beginner", pattern=r"^(beginner|intermediate|advanced|expert)$")
    difficulty: str = Field("normal", pattern=r"^(easy|normal|hard)$")
    minutes: int = Field(20, ge=5, le=180)


class FlagIn(BaseModel):
    challenge: str = Field(max_length=40)
    flag: str = Field(min_length=1, max_length=200)


class AskIn(BaseModel):
    question: str = Field(min_length=1, max_length=500)
    round_id: int | None = None


def _opponents(user: User) -> list[dict]:
    return [p for p in hub.presence() if p["user_id"] != user.id and p["role"] in ("red", "blue")]


def session_dict(gs: GameSession, names: dict[int, str] | None = None) -> dict:
    names = names or {}
    return {"id": gs.id, "mode": gs.mode, "status": gs.status, "round_id": gs.round_id, "difficulty": gs.difficulty,
            "minutes": gs.minutes, "ai_side": gs.ai_side, "ai_level": gs.ai_level,
            "red": names.get(gs.red_user_id), "blue": names.get(gs.blue_user_id),
            "red_user_id": gs.red_user_id, "blue_user_id": gs.blue_user_id,
            "created_at": iso(gs.created_at), "ended_at": iso(gs.ended_at), "result": gs.result}


async def _names(db) -> dict[int, str]:
    return {u.id: u.display_name for u in (await db.execute(select(User))).scalars()}


@router.get("/modes")
async def modes(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    running = engine.state.get("round_id")
    finished = (await db.execute(select(func.count(Round.id)).where(Round.status == "finished"))).scalar() or 0
    opp = _opponents(user)
    busy = "Сейчас идёт игра — к ней можно вернуться" if running else None
    return {
        "running": bool(running),
        "can_play": user.role in ("red", "blue"),
        "modes": {
            "cyber_war": {"available": not running and bool(opp),
                          "status": busy or (f"Соперник онлайн: {opp[0]['display_name']} ({opp[0]['role'].upper()})"
                                             if opp else "Ждём второго игрока — пусть он войдёт со второго компьютера"),
                          "opponent": opp[0] if opp else None},
            "pvai": {"available": not running, "status": busy or "Доступно: ИИ-противник готов"},
            "ctf": {"available": not running, "status": busy or "Доступно: флаги генерируются заново"},
            "replay": {"available": finished > 0, "status": f"Записано игр: {finished}" if finished
                       else "Пока нет записанных игр — сыграйте первую"},
            "training": {"available": not running, "status": busy or "Доступно: без соперника и без давления"},
        },
        "ai_levels": {k: v["label"] for k, v in LEVELS.items()},
    }


@router.post("/sessions")
async def create_session(body: SessionIn, request: Request, user: User = Depends(current_user),
                         db: AsyncSession = Depends(get_db)):
    return await start_game(db, request, user, mode=body.mode, side=body.side, ai_level=body.ai_level,
                            difficulty=body.difficulty, minutes=body.minutes)


async def start_game(db, request: Request, user: User, *, mode: str, side: str = "red", ai_level: str = "beginner",
                     difficulty: str = "normal", minutes: int = 20, keys: list[str] | None = None) -> dict:
    """Shared by the arena, the daily challenge and lesson practice."""
    body = SessionIn.model_construct(mode=mode, side=side, ai_level=ai_level, difficulty=difficulty, minutes=minutes)
    if user.role not in ("red", "blue"):
        raise HTTPException(403, "Администратор и учитель не участвуют в играх — войдите аккаунтом игрока")
    if engine.state.get("round_id"):
        raise HTTPException(409, "Уже идёт игра. Вернитесь в неё или завершите её.")
    side = "red" if body.mode in ("ctf", "daily") else body.side
    red_id = blue_id = None
    ai = None
    if body.mode == "cyber_war":
        opp = [p for p in _opponents(user) if p["role"] != side]
        if not opp:
            others = _opponents(user)
            if others:
                raise HTTPException(409, f"{others[0]['display_name']} сейчас тоже играет за {others[0]['role'].upper()}."
                                         f" Выберите другую сторону или попросите соперника сменить роль.")
            raise HTTPException(409, "Второй игрок не в сети. Пусть он откроет сайт и войдёт на втором компьютере.")
        other_id = opp[0]["user_id"]
        red_id, blue_id = (user.id, other_id) if side == "red" else (other_id, user.id)
    elif body.mode == "pvai":
        ai_name = "ai_blue" if side == "red" else "ai_red"
        ai_user = (await db.execute(select(User).where(User.username == ai_name))).scalar_one_or_none()
        if not ai_user:
            raise HTTPException(500, "Не найдена учётная запись ИИ")
        red_id, blue_id = (user.id, ai_user.id) if side == "red" else (ai_user.id, user.id)
        ai = {"side": "blue" if side == "red" else "red", "level": body.ai_level, "user_id": ai_user.id}
    elif body.mode == "ctf":
        red_id = user.id
        keys = sorted(random.sample(FLAG_KEYS, CTF_COUNT[body.difficulty]))
    elif body.mode == "daily":
        red_id = user.id
    else:  # training
        red_id, blue_id = (user.id, None) if side == "red" else (None, user.id)
    # switch the player's team if needed (new token, old one is invalidated)
    token = None
    u = await db.get(User, user.id)
    if u.role != side:
        if body.mode == "cyber_war" and any(p["role"] == side and p["user_id"] != user.id for p in hub.presence()):
            raise HTTPException(409, f"Роль {side.upper()} уже занята другим игроком")
        u.role = side
        u.token_version += 1
        await db.commit()
        token = create_token(u)
    sid = str(uuid.uuid4())
    try:
        rid = await engine.start_round(u, body.difficulty, body.minutes, mode=body.mode, red_id=red_id, blue_id=blue_id,
                                       session_id=sid, ai=ai, keys=keys)
    except ActionError as exc:
        raise HTTPException(409, str(exc))
    gs = GameSession(id=sid, mode=body.mode, round_id=rid, created_by=user.id, red_user_id=red_id,
                     blue_user_id=blue_id, ai_side=ai["side"] if ai else None, ai_level=body.ai_level if ai else None,
                     difficulty=body.difficulty, minutes=body.minutes)
    db.add(gs)
    await db.commit()
    if ai:
        await ai_controller.start_for_round()
    await hub.broadcast({"type": "session", "action": "started", "session_id": sid, "mode": body.mode, "round_id": rid})
    await audit(user, "game.start", request, mode=body.mode, session_id=sid, side=side, ai_level=body.ai_level if ai else None)
    return {"session": session_dict(gs, await _names(db)), "token": token, "user": user_dict(u)}


@router.get("/current")
async def current(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    """Session restore: everything a client needs to rejoin the running game after a reconnect / reload."""
    rid = engine.state.get("round_id")
    if not rid:
        return {"session": None}
    gs = await session_for_round(db, rid)
    if not gs:  # round started from the classic dashboard
        rnd = await db.get(Round, rid)
        return {"session": {"id": None, "mode": "cyber_war", "round_id": rid, "status": "running",
                            "red_user_id": rnd.red_user_id, "blue_user_id": rnd.blue_user_id,
                            "difficulty": rnd.difficulty}, "my_side": _my_side(user, rnd.red_user_id, rnd.blue_user_id),
                "ai": None, "ends_at": engine.state.get("ends_at")}
    return {"session": session_dict(gs, await _names(db)), "my_side": _my_side(user, gs.red_user_id, gs.blue_user_id),
            "ai": ai_controller.status(), "ends_at": engine.state.get("ends_at"), "server_time": iso(datetime.now(timezone.utc))}


def _my_side(user: User, red_id, blue_id) -> str | None:
    return "red" if user.id == red_id else "blue" if user.id == blue_id else None


@router.post("/current/stop")
async def stop_current(request: Request, user: User = Depends(current_user)):
    rid = engine.state.get("round_id")
    if not rid:
        raise HTTPException(409, "Нет активной игры")
    res = await engine.end_round(f"завершено игроком {user.display_name}", user)
    await audit(user, "game.stop", request, round_id=rid)
    return res


@router.get("/sessions")
async def sessions(user: User = Depends(current_user), db: AsyncSession = Depends(get_db),
                   limit: int = Query(50, le=200)):
    names = await _names(db)
    rows = (await db.execute(select(GameSession).order_by(desc(GameSession.created_at)).limit(limit))).scalars().all()
    out = [session_dict(g, names) for g in rows]
    # classic rounds (started from the dashboard) are listed too so every game can be replayed
    known = {g.round_id for g in rows}
    for r in (await db.execute(select(Round).where(Round.status == "finished").order_by(desc(Round.id)).limit(limit))).scalars():
        if r.id not in known:
            out.append({"id": None, "mode": "cyber_war", "status": r.status, "round_id": r.id, "difficulty": r.difficulty,
                        "red": names.get(r.red_user_id), "blue": names.get(r.blue_user_id), "created_at": iso(r.started_at),
                        "ended_at": iso(r.ended_at), "result": {"winner": r.winner, "scores": {"red": r.red_score, "blue": r.blue_score}}})
    out.sort(key=lambda x: x["created_at"] or "", reverse=True)
    return out[:limit]


async def _finished_round(db, round_id: int, user: User) -> Round:
    rnd = await db.get(Round, round_id)
    if not rnd:
        raise HTTPException(404, "Игра не найдена")
    if rnd.status != "finished" and user.role != "admin":
        raise HTTPException(409, "Игра ещё идёт — запись и результаты будут доступны после её окончания")
    return rnd


@router.get("/result/{round_id}")
async def result(round_id: int, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    return await build_result(db, await _finished_round(db, round_id, user))


@router.get("/replay/{round_id}")
async def replay(round_id: int, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    return await build_replay(db, await _finished_round(db, round_id, user))


async def on_round_end(round_id: int, res: dict) -> None:
    """Engine hook: close the game session, store its result summary, evaluate achievements."""
    from ..db import SessionLocal
    async with SessionLocal() as db:
        gs = await session_for_round(db, round_id)
        rnd = await db.get(Round, round_id)
        if gs and rnd:
            gs.status = "finished"
            gs.ended_at = datetime.now(timezone.utc)
            gs.result = {"winner": rnd.winner, "scores": {"red": rnd.red_score, "blue": rnd.blue_score},
                         "reason": res.get("reason")}
            await db.commit()
        await progress.check_round(db, round_id)
    await hub.broadcast({"type": "session", "action": "finished", "round_id": round_id, "winner": res.get("winner")})


# ------------------------------------------------------------------ CTF arena
def _ctf_active() -> bool:
    return engine.state.get("mode") in ("ctf", "daily") and bool(engine.state.get("round_id"))


@router.get("/ctf/challenges")
async def ctf_challenges(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    if not _ctf_active():
        return {"active": False, "challenges": []}
    rid = engine.state["round_id"]
    solved = {s.challenge: s for s in (await db.execute(select(CtfSubmission).where(
        CtfSubmission.round_id == rid, CtfSubmission.user_id == user.id, CtfSubmission.correct.is_(True)))).scalars()}
    tries = dict((await db.execute(select(CtfSubmission.challenge, func.count(CtfSubmission.id)).where(
        CtfSubmission.round_id == rid, CtfSubmission.user_id == user.id).group_by(CtfSubmission.challenge))).all())
    out = []
    for k in engine.state.get("vulns", {}):
        spec = CATALOG[k]
        pts = int(SEV_POINTS[spec["severity"]] * DIFF_MULT[engine.state["difficulty"]])
        out.append({"key": k, "title": VULN_KB[k]["name"], "node": spec["node"], "category": spec["category"],
                    "difficulty": "легко" if spec["difficulty"] == "easy" else "средне",
                    "points": pts, "hint": VULN_KB[k]["red_hint"], "solved": k in solved,
                    "solved_at": iso(solved[k].ts) if k in solved else None, "attempts": tries.get(k, 0)})
    out.sort(key=lambda c: c["points"])
    return {"active": True, "round_id": rid, "session_id": engine.state.get("session_id"),
            "ends_at": engine.state.get("ends_at"), "started_at": engine.state.get("started_at"), "challenges": out}


@router.post("/ctf/submit")
async def ctf_submit(body: FlagIn, request: Request, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    if not _ctf_active():
        raise HTTPException(409, "CTF-игра сейчас не идёт")
    rid, sid = engine.state["round_id"], engine.state.get("session_id") or ""
    is_daily = engine.state.get("mode") == "daily"  # captured now: a single-flag daily round ends on submit
    v = engine.state.get("vulns", {}).get(body.challenge)
    if not v:
        raise HTTPException(404, "Нет такого задания в этой игре")
    already = (await db.execute(select(CtfSubmission).where(CtfSubmission.round_id == rid, CtfSubmission.user_id == user.id,
                                                            CtfSubmission.challenge == body.challenge,
                                                            CtfSubmission.correct.is_(True)))).scalars().first()
    if already:
        return {"correct": True, "points": 0, "message": "Это задание уже решено"}
    correct = body.flag.strip() == v["flag"]
    points = 0
    message = "Неверный флаг. Флаг выглядит как CLX{16 шестнадцатеричных символов} и находится внутри учебного сервера."
    if correct:
        spec = CATALOG[body.challenge]
        try:
            r = await engine.submit_finding(user, spec["node"], spec["category"], body.flag.strip())
            points = r["points"]
        except ActionError as exc:
            raise HTTPException(409, str(exc))
        u = await db.get(User, user.id)
        u.xp += max(10, points // 3)
        message = f"Флаг принят! +{points} очков, +{max(10, points // 3)} XP"
    db.add(CtfSubmission(session_id=sid, round_id=rid, user_id=user.id, challenge=body.challenge, correct=correct,
                         points=points))
    await db.commit()
    await audit(user, "ctf.submit", request, challenge=body.challenge, correct=correct)
    if correct:
        await progress.on_flag(db, user.id, rid, daily=is_daily)
        await hub.broadcast({"type": "ctf", "user": user.display_name, "challenge": body.challenge})
    return {"correct": correct, "points": points, "message": message}


@router.get("/ctf/leaderboard")
async def ctf_leaderboard(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(CtfSubmission.user_id, func.sum(CtfSubmission.points), func.count(CtfSubmission.id))
                             .where(CtfSubmission.correct.is_(True)).group_by(CtfSubmission.user_id))).all()
    names = await _names(db)
    board = [{"user": names.get(uid, "?"), "user_id": uid, "points": int(p or 0), "solves": n} for uid, p, n in rows]
    board.sort(key=lambda r: (-r["points"], -r["solves"]))
    return board


@router.get("/ctf/history")
async def ctf_history(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(CtfSubmission).where(CtfSubmission.user_id == user.id)
                             .order_by(desc(CtfSubmission.id)).limit(100))).scalars().all()
    return [{"ts": iso(s.ts), "round_id": s.round_id, "challenge": s.challenge,
             "title": VULN_KB.get(s.challenge, {}).get("name", s.challenge), "correct": s.correct, "points": s.points}
            for s in rows]


# ------------------------------------------------------------------ AI Security Assistant
@router.post("/assistant/ask")
async def assistant_ask(body: AskIn, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    return await assistant.ask(db, user, body.question, body.round_id)


@router.get("/assistant/vulns")
async def assistant_vulns(round_id: int | None = None, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    return await assistant.vulnerabilities(db, user, round_id) | {"disclaimer": assistant.DISCLAIMER}


@router.get("/assistant/logs")
async def assistant_logs(round_id: int | None = None, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    return await assistant.analyze_logs(db, user, round_id) | {"disclaimer": assistant.DISCLAIMER}


@router.get("/assistant/hardening")
async def assistant_hardening(round_id: int | None = None, user: User = Depends(current_user),
                              db: AsyncSession = Depends(get_db)):
    return await assistant.hardening(db, user, round_id) | {"disclaimer": assistant.DISCLAIMER}


@router.get("/assistant/alert/{alert_id}")
async def assistant_alert(alert_id: int, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    return await assistant.explain_alert(db, user, alert_id) | {"disclaimer": assistant.DISCLAIMER}
