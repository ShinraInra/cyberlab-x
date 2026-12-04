"""Teacher mode: a teacher creates study groups, gives assignments and watches every student's progress.
The teacher role is granted by an administrator (never self-assigned)."""
from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_db
from ..game import progress as pg
from ..lab.engine import iso
from ..lab.scenarios import CATALOG
from ..models import Assignment, CtfSubmission, GameSession, GroupMember, LessonProgress, StudyGroup, User
from ..security import audit, require_roles

router = APIRouter(prefix="/api/teacher", tags=["teacher"])
TEACHER = require_roles("teacher", "admin")
GAME_TARGETS = {"pvai": "Игра против ИИ", "cyber_war": "Cyber War", "ctf": "CTF Arena", "training": "Тренировка"}


class GroupIn(BaseModel):
    name: str = Field(min_length=2, max_length=80)


class AssignmentIn(BaseModel):
    title: str = Field(min_length=2, max_length=120)
    kind: str = Field(pattern=r"^(lesson|daily|game)$")
    target: str = Field("", max_length=40)
    note: str = Field("", max_length=500)
    due_days: int | None = Field(None, ge=1, le=90)


def _aware(dt):
    return dt.replace(tzinfo=timezone.utc) if dt is not None and dt.tzinfo is None else dt


async def assignment_status(db, a: Assignment, user_id: int) -> dict:
    """Checks the real records: passed lesson / solved daily flag / finished game of that mode."""
    since = _aware(a.created_at)
    done_at = None
    if a.kind == "lesson":
        lp = (await db.execute(select(LessonProgress).where(LessonProgress.user_id == user_id,
                                                            LessonProgress.lesson == a.target))).scalars().first()
        if lp and lp.passed:
            done_at = _aware(lp.ts)
    elif a.kind == "daily":
        for day, info in await pg.daily_solves(db, user_id):
            ts = datetime.fromisoformat(info["ts"])
            if ts >= since:
                done_at = ts
                break
    else:
        for g in (await db.execute(select(GameSession).where(GameSession.mode == a.target,
                                                             GameSession.status == "finished"))).scalars():
            if user_id in (g.red_user_id, g.blue_user_id) and _aware(g.created_at) >= since:
                done_at = _aware(g.ended_at or g.created_at)
                break
    due = _aware(a.due)
    return {"done": done_at is not None, "done_at": iso(done_at),
            "late": bool(done_at and due and done_at > due) or bool(not done_at and due and datetime.now(timezone.utc) > due)}


def assignment_dict(a: Assignment) -> dict:
    target_title = (pg.VULN_KB[a.target]["name"] if a.kind == "lesson" and a.target in pg.VULN_KB
                    else GAME_TARGETS.get(a.target, "") if a.kind == "game" else "Задание дня")
    return {"id": a.id, "group_id": a.group_id, "title": a.title, "kind": a.kind, "target": a.target,
            "target_title": target_title, "note": a.note, "due": iso(a.due), "created_at": iso(a.created_at)}


async def _own_group(db, gid: int, user: User) -> StudyGroup:
    g = await db.get(StudyGroup, gid)
    if not g or (g.teacher_id != user.id and user.role != "admin"):
        raise HTTPException(404, "Группа не найдена")
    return g


@router.get("/groups")
async def groups(user: User = Depends(TEACHER), db: AsyncSession = Depends(get_db)):
    q = select(StudyGroup) if user.role == "admin" else select(StudyGroup).where(StudyGroup.teacher_id == user.id)
    out = []
    for g in (await db.execute(q.order_by(StudyGroup.id))).scalars():
        members = (await db.execute(select(GroupMember).where(GroupMember.group_id == g.id))).scalars().all()
        tasks = (await db.execute(select(Assignment).where(Assignment.group_id == g.id))).scalars().all()
        out.append({"id": g.id, "name": g.name, "code": g.code, "members": len(members), "assignments": len(tasks),
                    "created_at": iso(g.created_at)})
    return out


@router.post("/groups")
async def create_group(body: GroupIn, request: Request, user: User = Depends(TEACHER), db: AsyncSession = Depends(get_db)):
    code = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(8))
    g = StudyGroup(name=body.name.strip(), teacher_id=user.id, code=code)
    db.add(g)
    await db.commit()
    await audit(user, "teacher.group_create", request, group=g.name)
    return {"id": g.id, "name": g.name, "code": g.code}


@router.delete("/groups/{gid}")
async def delete_group(gid: int, request: Request, user: User = Depends(TEACHER), db: AsyncSession = Depends(get_db)):
    g = await _own_group(db, gid, user)
    for m in (await db.execute(select(GroupMember).where(GroupMember.group_id == gid))).scalars():
        await db.delete(m)
    for a in (await db.execute(select(Assignment).where(Assignment.group_id == gid))).scalars():
        await db.delete(a)
    await db.delete(g)
    await db.commit()
    await audit(user, "teacher.group_delete", request, group=gid)
    return {"ok": True}


@router.get("/groups/{gid}")
async def group_detail(gid: int, user: User = Depends(TEACHER), db: AsyncSession = Depends(get_db)):
    g = await _own_group(db, gid, user)
    members = (await db.execute(select(GroupMember).where(GroupMember.group_id == gid))).scalars().all()
    tasks = (await db.execute(select(Assignment).where(Assignment.group_id == gid).order_by(Assignment.id))).scalars().all()
    students = []
    for m in members:
        u = await db.get(User, m.user_id)
        if not u:
            continue
        prof = await pg.profile(db, u)
        statuses = {a.id: await assignment_status(db, a, u.id) for a in tasks}
        students.append({"user_id": u.id, "name": u.display_name, "username": u.username, "rank": prof["rank"],
                         "totals": prof["totals"], "weak": prof["topics"]["weak"], "strong": prof["topics"]["strong"],
                         "last_game": prof["history"][0]["date"] if prof["history"] else None,
                         "assignments": statuses, "done": sum(s["done"] for s in statuses.values())})
    return {"group": {"id": g.id, "name": g.name, "code": g.code},
            "assignments": [assignment_dict(a) for a in tasks], "students": students,
            "lessons": [{"key": k, "title": pg.VULN_KB[k]["name"]} for k in pg.LESSON_ORDER],
            "game_targets": GAME_TARGETS}


@router.post("/groups/{gid}/assignments")
async def add_assignment(gid: int, body: AssignmentIn, request: Request, user: User = Depends(TEACHER),
                         db: AsyncSession = Depends(get_db)):
    await _own_group(db, gid, user)
    if body.kind == "lesson" and body.target not in CATALOG:
        raise HTTPException(400, "Выберите урок из учебника")
    if body.kind == "game" and body.target not in GAME_TARGETS:
        raise HTTPException(400, "Выберите режим игры")
    a = Assignment(group_id=gid, title=body.title.strip(), kind=body.kind,
                   target=body.target if body.kind != "daily" else "", note=body.note.strip(),
                   due=datetime.now(timezone.utc) + timedelta(days=body.due_days) if body.due_days else None)
    db.add(a)
    await db.commit()
    await audit(user, "teacher.assignment_create", request, group=gid, kind=body.kind, target=body.target)
    return assignment_dict(a)


@router.delete("/groups/{gid}/assignments/{aid}")
async def delete_assignment(gid: int, aid: int, request: Request, user: User = Depends(TEACHER),
                            db: AsyncSession = Depends(get_db)):
    await _own_group(db, gid, user)
    a = await db.get(Assignment, aid)
    if not a or a.group_id != gid:
        raise HTTPException(404, "Задание не найдено")
    await db.delete(a)
    await db.commit()
    await audit(user, "teacher.assignment_delete", request, group=gid, assignment=aid)
    return {"ok": True}


@router.delete("/groups/{gid}/members/{uid}")
async def remove_member(gid: int, uid: int, request: Request, user: User = Depends(TEACHER),
                        db: AsyncSession = Depends(get_db)):
    await _own_group(db, gid, user)
    for m in (await db.execute(select(GroupMember).where(GroupMember.group_id == gid, GroupMember.user_id == uid))).scalars():
        await db.delete(m)
    await db.commit()
    await audit(user, "teacher.member_remove", request, group=gid, member=uid)
    return {"ok": True}


@router.get("/students/{uid}")
async def student_profile(uid: int, user: User = Depends(TEACHER), db: AsyncSession = Depends(get_db)):
    if user.role != "admin":
        mine = {g.id for g in (await db.execute(select(StudyGroup).where(StudyGroup.teacher_id == user.id))).scalars()}
        rows = (await db.execute(select(GroupMember).where(GroupMember.user_id == uid))).scalars().all()
        if not any(m.group_id in mine for m in rows):
            raise HTTPException(404, "Ученик не найден в ваших группах")
    u = await db.get(User, uid)
    if not u:
        raise HTTPException(404, "Ученик не найден")
    return await pg.profile(db, u)
