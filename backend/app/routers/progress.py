"""Profile, ranks, achievements, textbook (lessons + quizzes + practice), monthly season,
daily challenge, beginner guide and the student side of study groups."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_db
from ..game import progress as pg
from ..lab.engine import engine, iso
from ..lab.scenarios import CATALOG
from ..models import Alert, Assignment, Event, GroupMember, LessonProgress, StudyGroup, User
from ..security import audit, current_user
from .game import start_game
from .teacher import assignment_dict, assignment_status

router = APIRouter(prefix="/api/progress", tags=["progress"])


class QuizIn(BaseModel):
    answers: dict[str, int] = Field(default_factory=dict)


class JoinIn(BaseModel):
    code: str = Field(min_length=4, max_length=12)


@router.get("/me")
async def me(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    return await pg.profile(db, user)


@router.get("/ranks")
async def ranks(user: User = Depends(current_user)):
    return {"ranks": [{"xp": xp, "title": t} for xp, t in pg.RANKS], "mine": pg.rank_for(user.xp)}


# ------------------------------------------------------------------ textbook
def _lp_dict(lp: LessonProgress | None) -> dict:
    if not lp:
        return {"passed": False, "best_score": 0, "total": 0, "attempts": 0, "practiced": False}
    return {"passed": lp.passed, "best_score": lp.best_score, "total": lp.total, "attempts": lp.attempts,
            "practiced": lp.practiced, "ts": iso(lp.ts)}


async def _lp(db, user_id: int, key: str) -> LessonProgress | None:
    return (await db.execute(select(LessonProgress).where(LessonProgress.user_id == user_id,
                                                          LessonProgress.lesson == key))).scalars().first()


@router.get("/lessons")
async def lessons(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    mine = {lp.lesson: lp for lp in (await db.execute(select(LessonProgress).where(LessonProgress.user_id == user.id))).scalars()}
    return [pg.lesson_card(k) | {"progress": _lp_dict(mine.get(k))} for k in pg.LESSON_ORDER]


@router.get("/lessons/{key}")
async def lesson(key: str, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    if key not in CATALOG:
        raise HTTPException(404, "Урок не найден")
    return pg.lesson_full(key) | {"progress": _lp_dict(await _lp(db, user.id, key)),
                                  "pass_score": round(pg.PASS_SHARE * len(pg.quiz_for(key)))}


@router.post("/lessons/{key}/quiz")
async def quiz(key: str, body: QuizIn, request: Request, user: User = Depends(current_user),
               db: AsyncSession = Depends(get_db)):
    if key not in CATALOG:
        raise HTTPException(404, "Урок не найден")
    res = pg.grade_quiz(key, body.answers)
    lp = await _lp(db, user.id, key)
    if not lp:
        lp = LessonProgress(user_id=user.id, lesson=key)
        db.add(lp)
    first_pass = res["passed"] and not lp.passed
    lp.attempts = (lp.attempts or 0) + 1
    lp.best_score = max(lp.best_score or 0, res["score"])
    lp.total = res["total"]
    if first_pass:
        lp.passed = True
        lp.ts = datetime.now(timezone.utc)
        u = await db.get(User, user.id)
        u.xp += 40
    await db.commit()
    await audit(user, "lesson.quiz", request, lesson=key, score=res["score"], passed=res["passed"])
    if first_pass:
        n = len((await db.execute(select(LessonProgress).where(LessonProgress.user_id == user.id,
                                                               LessonProgress.passed.is_(True)))).scalars().all())
        if n >= 5:
            await pg.award(db, user.id, "scholar")
        if n >= len(CATALOG):
            await pg.award(db, user.id, "professor")
    return res | {"xp": 40 if first_pass else 0,
                  "message": ("Тест сдан! +40 XP. Теперь закрепите знания на практике." if first_pass else
                              "Тест сдан повторно." if res["passed"] else
                              f"Нужно минимум {round(pg.PASS_SHARE * res['total'])} из {res['total']}. Перечитайте урок и попробуйте снова.")}


@router.post("/lessons/{key}/practice")
async def practice(key: str, request: Request, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    """Starts a real training game in the lab with exactly this vulnerability enabled."""
    if key not in CATALOG:
        raise HTTPException(404, "Урок не найден")
    if not await _lp(db, user.id, key):
        db.add(LessonProgress(user_id=user.id, lesson=key))
        await db.commit()
    return await start_game(db, request, user, mode="training", side="red", difficulty="easy", minutes=15, keys=[key])


# ------------------------------------------------------------------ season
@router.get("/season")
async def season(month: str | None = None, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    now = datetime.now(timezone.utc)
    cur = f"{now.year:04d}-{now.month:02d}"
    month = month or cur
    if len(month) != 7 or month[4] != "-" or not (month[:4] + month[5:]).isdigit():
        raise HTTPException(400, "Месяц в формате ГГГГ-ММ")
    months = []
    y, m = now.year, now.month
    for _ in range(6):
        months.append(f"{y:04d}-{m:02d}")
        y, m = (y, m - 1) if m > 1 else (y - 1, 12)
    return {"month": month, "current": month == cur, "months": months, "rules": pg.SEASON_RULES,
            "table": await pg.season_table(db, month)}


# ------------------------------------------------------------------ daily challenge
@router.get("/daily")
async def daily(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    today = datetime.now(timezone.utc).date()
    key = pg.daily_key(today)
    solves = await pg.daily_solves(db)
    best: dict[int, dict] = {}
    for day, info in solves:
        if day == today and (info["user_id"] not in best or info["seconds"] < best[info["user_id"]]["seconds"]):
            best[info["user_id"]] = info
    names = {u.id: u.display_name for u in (await db.execute(select(User))).scalars()}
    board = sorted(({"user": names.get(uid, "?"), "user_id": uid, "seconds": i["seconds"], "ts": i["ts"]}
                    for uid, i in best.items()), key=lambda r: r["seconds"])
    mine_days = sorted({d for d, i in solves if i["user_id"] == user.id}, reverse=True)
    streak = 0
    for i, d in enumerate(mine_days):
        if d.toordinal() == today.toordinal() - i or (i == 0 and d.toordinal() == today.toordinal() - 1):
            streak += 1
        else:
            break
    kb = pg.VULN_KB[key]
    running = engine.state.get("mode") == "daily" and engine.state.get("round_id")
    return {"date": today.isoformat(), "key": key, "title": kb["name"], "node": CATALOG[key]["node"],
            "hint": kb["red_hint"], "solved": user.id in best, "my": best.get(user.id), "streak": streak,
            "leaderboard": board, "running": bool(running), "minutes": 15}


@router.post("/daily/start")
async def daily_start(request: Request, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    return await start_game(db, request, user, mode="daily", side="red", difficulty="easy", minutes=15,
                            keys=[pg.daily_key()])


# ------------------------------------------------------------------ beginner guide (first attack / first defense)
RED_STEPS = [
    ("discovery", "Найдите узлы сети", "Red Team → Сканер → «Обнаружить узлы». Так вы узнаете, какие серверы есть в учебной сети."),
    ("scan", "Просканируйте сервер", "Выберите web-01 и нажмите «Сканировать», чтобы увидеть открытые порты и службы."),
    ("web_test", "Изучите веб-приложение", "Откройте «Веб-лаборатория» и запросите, например, /robots.txt на web-01."),
    ("finding", "Сдайте находку", "Нашли флаг CLX{…}? Вставьте его в форму «Сдать находку» — это и есть успешная атака."),
]
BLUE_STEPS = [
    ("detection_rule", "Включите правило обнаружения", "Blue Team → «Правила IDS»: включите хотя бы одно правило, например SQL injection."),
    ("audit", "Проверьте сервер", "Нажмите «Аудит узла» для web-01 — так защитник находит уязвимости до атакующего."),
    ("ack", "Разберите алерт", "Откройте SOC и отметьте алерт как разобранный (кнопка «Принять»)."),
    ("remediation", "Исправьте уязвимость", "В карточке найденной уязвимости нажмите «Исправить»."),
]


@router.get("/guide")
async def guide(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    rid = engine.state.get("round_id")
    side = user.role if user.role in ("red", "blue") else None
    steps = RED_STEPS if side == "red" else BLUE_STEPS if side == "blue" else []
    done: set[str] = set()
    if rid and side:
        q = select(Event.kind, Event.title).where(Event.round_id == rid, Event.actor_id == user.id)
        for kind, title in (await db.execute(q)).all():
            if kind == "finding" and not title.startswith("Находка принята"):
                continue
            done.add(kind)
        acked = (await db.execute(select(Alert.id).where(Alert.round_id == rid, Alert.acked_by == user.id))).first()
        if acked:
            done.add("ack")
    return {"round_id": rid, "side": side,
            "steps": [{"key": k, "title": t, "how": h, "done": k in done} for k, t, h in steps]}


# ------------------------------------------------------------------ student side of study groups
@router.post("/groups/join")
async def join_group(body: JoinIn, request: Request, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    g = (await db.execute(select(StudyGroup).where(StudyGroup.code == body.code.strip().upper()))).scalars().first()
    if not g:
        raise HTTPException(404, "Группа с таким кодом не найдена. Проверьте код у учителя.")
    if user.role not in ("red", "blue"):
        raise HTTPException(403, "В группу вступают аккаунты игроков")
    exists = (await db.execute(select(GroupMember).where(GroupMember.group_id == g.id,
                                                         GroupMember.user_id == user.id))).scalars().first()
    if not exists:
        db.add(GroupMember(group_id=g.id, user_id=user.id))
        await db.commit()
        await audit(user, "group.join", request, group=g.id)
    return {"group": {"id": g.id, "name": g.name}}


@router.get("/assignments")
async def my_assignments(user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    out = []
    for m in (await db.execute(select(GroupMember).where(GroupMember.user_id == user.id))).scalars():
        g = await db.get(StudyGroup, m.group_id)
        if not g:
            continue
        teacher = await db.get(User, g.teacher_id)
        tasks = (await db.execute(select(Assignment).where(Assignment.group_id == g.id).order_by(Assignment.id))).scalars().all()
        out.append({"group": {"id": g.id, "name": g.name, "teacher": teacher.display_name if teacher else "—"},
                    "assignments": [assignment_dict(a) | await assignment_status(db, a, user.id) for a in tasks]})
    return out
