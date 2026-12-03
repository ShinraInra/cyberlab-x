from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import get_settings
from ..db import get_db
from ..hub import hub
from ..lab.engine import engine
from ..models import User
from ..schemas import LoginIn, PasswordIn, ProfileIn, RegisterIn, RoleIn, user_dict
from ..security import (audit, client_ip, create_token, current_user, hash_password, login_limiter,
                        validate_password_strength, verify_password)

router = APIRouter(prefix="/api/auth", tags=["auth"])
settings = get_settings()


@router.post("/login")
async def login(body: LoginIn, request: Request, db: AsyncSession = Depends(get_db)):
    key = f"{client_ip(request)}:{body.username.lower()}"
    login_limiter.check(key)
    user = (await db.execute(select(User).where(User.username == body.username))).scalar_one_or_none()
    if not user or not user.is_active or user.username.startswith("ai_") \
            or not verify_password(body.password, user.password_hash):
        login_limiter.fail(key)
        await audit(None, "auth.login", request, success=False, username=body.username)
        raise HTTPException(401, "Invalid username or password")
    login_limiter.reset(key)
    await audit(user, "auth.login", request)
    return {"token": create_token(user), "user": user_dict(user)}


@router.post("/register")
async def register(body: RegisterIn, request: Request, db: AsyncSession = Depends(get_db)):
    if not settings.allow_registration:
        raise HTTPException(403, "Registration is disabled by the administrator")
    validate_password_strength(body.password)
    if body.username.lower().startswith("ai_"):
        raise HTTPException(400, "Имена, начинающиеся с ai_, зарезервированы для ИИ-противников")
    if (await db.execute(select(User).where(User.username == body.username))).scalar_one_or_none():
        raise HTTPException(409, "Username already taken")
    user = User(username=body.username, display_name=body.display_name, role=body.role,
                password_hash=hash_password(body.password))
    db.add(user)
    await db.commit()
    await audit(user, "auth.register", request, role=body.role)
    return {"token": create_token(user), "user": user_dict(user)}


@router.get("/me")
async def me(user: User = Depends(current_user)):
    return user_dict(user)


@router.post("/logout")
async def logout(request: Request, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    u = await db.get(User, user.id)
    u.token_version += 1  # invalidates every issued token for this account
    await db.commit()
    await audit(user, "auth.logout", request)
    return {"ok": True}


@router.post("/password")
async def change_password(body: PasswordIn, request: Request, user: User = Depends(current_user),
                          db: AsyncSession = Depends(get_db)):
    if not verify_password(body.old_password, user.password_hash):
        raise HTTPException(400, "Current password is wrong")
    validate_password_strength(body.new_password)
    u = await db.get(User, user.id)
    u.password_hash = hash_password(body.new_password)
    u.token_version += 1
    await db.commit()
    await audit(user, "auth.password_change", request)
    return {"token": create_token(u), "user": user_dict(u)}


@router.post("/role")
async def choose_role(body: RoleIn, request: Request, user: User = Depends(current_user),
                      db: AsyncSession = Depends(get_db)):
    if user.role == "admin":
        raise HTTPException(400, "Administrators do not play a team role")
    if engine.state.get("round_id"):
        raise HTTPException(409, "Roles can only be changed between rounds")
    taken = [p for p in hub.presence() if p["role"] == body.role and p["user_id"] != user.id]
    if taken:
        raise HTTPException(409, f"{taken[0]['display_name']} is already online as {body.role.upper()} team")
    u = await db.get(User, user.id)
    u.role = body.role
    u.token_version += 1
    await db.commit()
    await audit(user, "auth.role_change", request, role=body.role)
    return {"token": create_token(u), "user": user_dict(u)}


@router.patch("/profile")
async def profile(body: ProfileIn, user: User = Depends(current_user), db: AsyncSession = Depends(get_db)):
    u = await db.get(User, user.id)
    u.display_name = body.display_name
    await db.commit()
    return user_dict(u)
