from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..db import get_db
from ..hub import hub
from ..lab.engine import engine, iso
from ..models import AppSetting, AuditLog, User
from ..schemas import AdminUserIn, AdminUserPatch, SettingsIn, user_dict
from ..security import audit, hash_password, require_roles, validate_password_strength
from ..health import full_health

router = APIRouter(prefix="/api/admin", tags=["admin"])
ADMIN = require_roles("admin")


@router.get("/users")
async def users(user: User = Depends(ADMIN), db: AsyncSession = Depends(get_db)):
    online = {p["user_id"] for p in hub.presence()}
    return [user_dict(u) | {"online": u.id in online} for u in (await db.execute(select(User).order_by(User.id))).scalars()]


@router.post("/users")
async def create_user(body: AdminUserIn, request: Request, user: User = Depends(ADMIN), db: AsyncSession = Depends(get_db)):
    validate_password_strength(body.password)
    if (await db.execute(select(User).where(User.username == body.username))).scalar_one_or_none():
        raise HTTPException(409, "Такой логин уже занят")
    u = User(username=body.username, display_name=body.display_name, role=body.role,
             password_hash=hash_password(body.password))
    db.add(u)
    await db.commit()
    await audit(user, "admin.user_create", request, target=body.username, role=body.role)
    return user_dict(u)


@router.patch("/users/{uid}")
async def patch_user(uid: int, body: AdminUserPatch, request: Request, user: User = Depends(ADMIN),
                     db: AsyncSession = Depends(get_db)):
    u = await db.get(User, uid)
    if not u:
        raise HTTPException(404, "Не найдено")
    if u.id == user.id and (body.is_active is False or (body.role and body.role != "admin")):
        raise HTTPException(400, "Нельзя понизить или отключить самого себя")
    if body.role:
        u.role = body.role
    if body.is_active is not None:
        u.is_active = body.is_active
    if body.display_name:
        u.display_name = body.display_name
    if body.password:
        validate_password_strength(body.password)
        u.password_hash = hash_password(body.password)
    u.token_version += 1  # force re-login with new permissions
    await db.commit()
    await audit(user, "admin.user_update", request, target=u.username,
                changes=body.model_dump(exclude_none=True, exclude={"password"}) | ({"password": "***"} if body.password else {}))
    return user_dict(u)


@router.get("/audit")
async def audit_log(limit: int = Query(300, le=2000), user: User = Depends(ADMIN), db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit))).scalars().all()
    return [{"id": a.id, "ts": iso(a.ts), "username": a.username, "action": a.action, "ip": a.ip,
             "success": a.success, "details": a.details} for a in rows]


@router.get("/settings")
async def get_settings_(user: User = Depends(ADMIN)):
    return {"fog_of_war": hub.fog_of_war}


@router.put("/settings")
async def put_settings(body: SettingsIn, request: Request, user: User = Depends(ADMIN), db: AsyncSession = Depends(get_db)):
    row = await db.get(AppSetting, "fog_of_war")
    if row:
        row.value = {"enabled": body.fog_of_war}
    else:
        db.add(AppSetting(key="fog_of_war", value={"enabled": body.fog_of_war}))
    await db.commit()
    hub.fog_of_war = body.fog_of_war
    await audit(user, "admin.settings", request, fog_of_war=body.fog_of_war)
    await hub.broadcast({"type": "state_changed", "reason": "settings"})
    return {"fog_of_war": hub.fog_of_war}


@router.post("/lab/push")
async def push(request: Request, user: User = Depends(ADMIN)):
    res = await engine.push_configs()
    await audit(user, "admin.lab_push", request, result=res)
    return res


@router.get("/health")
async def health(user: User = Depends(ADMIN)):
    return await full_health()
