"""Tournaments: single-elimination bracket, every match is a series to 2 (Bo3) or 3 (Bo5) wins of real
Cyber War games with the sides swapped after every game."""
from __future__ import annotations

import math
import random
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import SessionLocal, get_db
from ..game import progress as pg
from ..hub import hub
from ..lab.engine import ActionError, engine, iso
from ..models import GameSession, Round, Tournament, TournamentMatch, TournamentPlayer, User
from ..schemas import user_dict
from ..security import audit, create_token, current_user

router = APIRouter(prefix="/api/tournaments", tags=["tournaments"])


class TournamentIn(BaseModel):
    name: str = Field(min_length=3, max_length=80)
    wins_needed: int = Field(2, ge=2, le=3)
    difficulty: str = Field("normal", pattern=r"^(easy|normal|hard)$")
    minutes: int = Field(15, ge=5, le=60)


async def _names(db) -> dict[int, str]:
    return {u.id: u.display_name for u in (await db.execute(select(User))).scalars()}


def match_dict(m: TournamentMatch, names: dict[int, str], t: Tournament) -> dict:
    g = len(m.games or [])
    # side swap: player 1 attacks in games 1, 3, 5; player 2 attacks in games 2, 4
    next_red = m.p1_id if g % 2 == 0 else m.p2_id
    return {"id": m.id, "stage": m.stage, "slot": m.slot, "status": m.status,
            "p1": {"id": m.p1_id, "name": names.get(m.p1_id)} if m.p1_id else None,
            "p2": {"id": m.p2_id, "name": names.get(m.p2_id)} if m.p2_id else None,
            "p1_wins": m.p1_wins, "p2_wins": m.p2_wins, "winner_id": m.winner_id,
            "games": m.games or [], "next_red_id": next_red if m.status in ("ready", "playing") else None,
            "wins_needed": t.wins_needed}


async def tournament_dict(db, t: Tournament) -> dict:
    names = await _names(db)
    players = (await db.execute(select(TournamentPlayer).where(TournamentPlayer.tournament_id == t.id))).scalars().all()
    matches = (await db.execute(select(TournamentMatch).where(TournamentMatch.tournament_id == t.id)
                                .order_by(TournamentMatch.stage, TournamentMatch.slot))).scalars().all()
    stages = max((m.stage for m in matches), default=0)
    return {"id": t.id, "name": t.name, "status": t.status, "wins_needed": t.wins_needed,
            "series": f"до {t.wins_needed} побед (Bo{2 * t.wins_needed - 1})", "difficulty": t.difficulty,
            "minutes": t.minutes, "created_by": t.created_by, "creator": names.get(t.created_by),
            "winner": names.get(t.winner_id) if t.winner_id else None, "winner_id": t.winner_id,
            "created_at": iso(t.created_at),
            "players": [{"id": p.user_id, "name": names.get(p.user_id)} for p in players],
            "stages": stages, "matches": [match_dict(m, names, t) for m in matches]}


async def _get(db, tid: int) -> Tournament:
    t = await db.get(Tournament, tid)
    if not t:
        raise HTTPException(404, "Турнир не найден")
    return t


@router.get("")
async def list_tournaments(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    ts = (await db.execute(select(Tournament).order_by(Tournament.id.desc()).limit(30))).scalars().all()
    return [await tournament_dict(db, t) for t in ts]


@router.get("/{tid}")
async def get_tournament(tid: int, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    return await tournament_dict(db, await _get(db, tid))


@router.post("")
async def create(body: TournamentIn, request: Request, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    t = Tournament(name=body.name.strip(), wins_needed=body.wins_needed, difficulty=body.difficulty,
                   minutes=body.minutes, created_by=user.id)
    db.add(t)
    await db.commit()
    if user.role in ("red", "blue"):
        db.add(TournamentPlayer(tournament_id=t.id, user_id=user.id))
        await db.commit()
    await audit(user, "tournament.create", request, tournament=t.id)
    await hub.broadcast({"type": "tournament", "id": t.id})
    return await tournament_dict(db, t)


@router.post("/{tid}/join")
async def join(tid: int, request: Request, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    t = await _get(db, tid)
    if t.status != "open":
        raise HTTPException(409, "Регистрация закрыта: турнир уже начался")
    if user.role not in ("red", "blue"):
        raise HTTPException(403, "Участвуют только аккаунты игроков")
    exists = (await db.execute(select(TournamentPlayer).where(TournamentPlayer.tournament_id == tid,
                                                              TournamentPlayer.user_id == user.id))).scalars().first()
    if not exists:
        if len((await db.execute(select(TournamentPlayer).where(TournamentPlayer.tournament_id == tid))).scalars().all()) >= 16:
            raise HTTPException(409, "В турнире уже 16 участников")
        db.add(TournamentPlayer(tournament_id=tid, user_id=user.id))
        await db.commit()
        await audit(user, "tournament.join", request, tournament=tid)
    await hub.broadcast({"type": "tournament", "id": tid})
    return await tournament_dict(db, t)


@router.post("/{tid}/leave")
async def leave(tid: int, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    t = await _get(db, tid)
    if t.status != "open":
        raise HTTPException(409, "Турнир уже начался")
    for p in (await db.execute(select(TournamentPlayer).where(TournamentPlayer.tournament_id == tid,
                                                              TournamentPlayer.user_id == user.id))).scalars():
        await db.delete(p)
    await db.commit()
    await hub.broadcast({"type": "tournament", "id": tid})
    return await tournament_dict(db, t)


async def _advance(db, t: Tournament, m: TournamentMatch) -> None:
    """Move the match winner into the next stage (or finish the tournament)."""
    nxt = (await db.execute(select(TournamentMatch).where(TournamentMatch.tournament_id == t.id,
                                                          TournamentMatch.stage == m.stage + 1,
                                                          TournamentMatch.slot == m.slot // 2))).scalars().first()
    if not nxt:
        t.status = "finished"
        t.winner_id = m.winner_id
        await db.commit()
        await pg.award(db, m.winner_id, "champion")
        return
    if m.slot % 2 == 0:
        nxt.p1_id = m.winner_id
    else:
        nxt.p2_id = m.winner_id
    nxt.status = "ready" if nxt.p1_id and nxt.p2_id else "waiting"
    await db.commit()


@router.post("/{tid}/start")
async def start(tid: int, request: Request, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    t = await _get(db, tid)
    if t.created_by != user.id and user.role != "admin":
        raise HTTPException(403, "Запустить турнир может только его создатель или администратор")
    if t.status != "open":
        raise HTTPException(409, "Турнир уже запущен")
    ids = [p.user_id for p in (await db.execute(select(TournamentPlayer).where(TournamentPlayer.tournament_id == tid))).scalars()]
    if len(ids) < 2:
        raise HTTPException(409, "Нужно минимум 2 участника")
    random.shuffle(ids)
    size = 2 ** math.ceil(math.log2(len(ids)))
    seeds = ids + [None] * (size - len(ids))
    # spread byes so that two byes never meet: pair seed i with seed size-1-i
    pairs = [(seeds[i], seeds[size - 1 - i]) for i in range(size // 2)]
    stages = int(math.log2(size))
    first: list[TournamentMatch] = []
    for slot, (a, b) in enumerate(pairs):
        m = TournamentMatch(tournament_id=tid, stage=1, slot=slot, p1_id=a, p2_id=b, games=[],
                            status="ready" if a and b else "done")
        db.add(m)
        first.append(m)
    for st in range(2, stages + 1):
        for slot in range(size // 2 ** st):
            db.add(TournamentMatch(tournament_id=tid, stage=st, slot=slot, games=[], status="waiting"))
    t.status = "running"
    await db.commit()
    for m in first:
        if m.status == "done":  # bye
            m.winner_id = m.p1_id or m.p2_id
            await db.commit()
            await _advance(db, t, m)
    await audit(user, "tournament.start", request, tournament=tid, players=len(ids))
    await hub.broadcast({"type": "tournament", "id": tid})
    return await tournament_dict(db, t)


async def _switch_role(db, uid: int, role: str) -> tuple[User, str | None]:
    u = await db.get(User, uid)
    if u.role == role:
        return u, None
    u.role = role
    u.token_version += 1
    await db.commit()
    hub.set_role(uid, role)
    return u, create_token(u)


@router.post("/{tid}/matches/{mid}/play")
async def play(tid: int, mid: int, request: Request, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    """Starts the next game of a series as a real Cyber War round; sides alternate every game."""
    t = await _get(db, tid)
    m = await db.get(TournamentMatch, mid)
    if not m or m.tournament_id != tid:
        raise HTTPException(404, "Матч не найден")
    if user.id not in (m.p1_id, m.p2_id):
        raise HTTPException(403, "Запустить игру матча может только его участник")
    if m.status not in ("ready", "playing"):
        raise HTTPException(409, "Матч ещё не готов или уже завершён")
    if engine.state.get("round_id"):
        raise HTTPException(409, "Сейчас идёт другая игра — дождитесь её окончания")
    online = {p["user_id"] for p in hub.presence()}
    other = m.p2_id if user.id == m.p1_id else m.p1_id
    if other not in online:
        raise HTTPException(409, "Соперник не в сети — игра начнётся, когда оба игрока онлайн")
    g = len(m.games or [])
    red_id, blue_id = (m.p1_id, m.p2_id) if g % 2 == 0 else (m.p2_id, m.p1_id)
    tokens = {}
    for uid, role in ((red_id, "red"), (blue_id, "blue")):
        u, tok = await _switch_role(db, uid, role)
        if tok:
            tokens[uid] = (u, tok)
    # the opponent's browser receives its new token over its websocket (its role changed for this game)
    for uid, (u, tok) in tokens.items():
        if uid != user.id:
            await hub.send_user(uid, {"type": "token", "token": tok, "user": user_dict(u),
                                      "reason": f"Турнир «{t.name}»: в этой игре вы играете за {u.role.upper()}"})
    await hub.broadcast_presence()
    sid = str(uuid.uuid4())
    me = await db.get(User, user.id)
    try:
        rid = await engine.start_round(me, t.difficulty, t.minutes, mode="cyber_war", red_id=red_id, blue_id=blue_id,
                                       session_id=sid)
    except ActionError as exc:
        raise HTTPException(409, str(exc))
    db.add(GameSession(id=sid, mode="cyber_war", round_id=rid, created_by=user.id, red_user_id=red_id,
                       blue_user_id=blue_id, difficulty=t.difficulty, minutes=t.minutes))
    m.games = (m.games or []) + [{"round_id": rid, "red_id": red_id, "blue_id": blue_id, "winner_id": None}]
    m.status = "playing"
    await db.commit()
    await hub.broadcast({"type": "session", "action": "started", "session_id": sid, "mode": "cyber_war", "round_id": rid})
    await hub.broadcast({"type": "tournament", "id": tid})
    await audit(user, "tournament.game_start", request, tournament=tid, match=mid, round_id=rid)
    mine = tokens.get(user.id)
    return {"round_id": rid, "session_id": sid, "token": mine[1] if mine else None, "user": user_dict(me)}


async def on_round_end(round_id: int, res: dict) -> None:
    """Engine hook: count the finished game in its tournament series."""
    async with SessionLocal() as db:
        for m in (await db.execute(select(TournamentMatch).where(TournamentMatch.status == "playing"))).scalars().all():
            games = [dict(x) for x in (m.games or [])]
            for gme in games:
                if gme["round_id"] != round_id:
                    continue
                rnd = await db.get(Round, round_id)
                win = rnd.winner if rnd else "draw"
                wid = gme["red_id"] if win == "red" else gme["blue_id"] if win == "blue" else None
                gme["winner_id"] = wid
                m.games = games
                if wid == m.p1_id:
                    m.p1_wins += 1
                elif wid == m.p2_id:
                    m.p2_wins += 1
                t = await db.get(Tournament, m.tournament_id)
                if max(m.p1_wins, m.p2_wins) >= t.wins_needed:
                    m.status = "done"
                    m.winner_id = m.p1_id if m.p1_wins > m.p2_wins else m.p2_id
                    await db.commit()
                    await _advance(db, t, m)
                else:
                    m.status = "ready"  # a draw is replayed, otherwise the next game with swapped sides
                    await db.commit()
                await hub.broadcast({"type": "tournament", "id": m.tournament_id})
                return
