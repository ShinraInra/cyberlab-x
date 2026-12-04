from __future__ import annotations

import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from .config import get_settings
from .db import SessionLocal, get_db
from .models import AuditLog, User

settings = get_settings()
bearer = HTTPBearer(auto_error=False)
ROLES = ("red", "blue", "admin", "teacher")


def hash_password(pw: str) -> str:
    return bcrypt.hashpw(pw.encode()[:72], bcrypt.gensalt(rounds=12)).decode()


def verify_password(pw: str, hashed: str) -> bool:
    try:
        return bcrypt.checkpw(pw.encode()[:72], hashed.encode())
    except ValueError:
        return False


def validate_password_strength(pw: str) -> None:
    if len(pw) < 10 or pw.lower() == pw or not any(c.isdigit() for c in pw):
        raise HTTPException(400, "Пароль должен быть не короче 10 символов и содержать большие и маленькие буквы и цифру")


def create_token(user: User) -> str:
    payload = {
        "sub": str(user.id),
        "role": user.role,
        "tv": user.token_version,
        "exp": datetime.now(timezone.utc) + timedelta(minutes=settings.jwt_ttl_minutes),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm="HS256")


async def user_from_token(token: str, db: AsyncSession) -> User | None:
    try:
        payload = jwt.decode(token, settings.jwt_secret, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None
    user = await db.get(User, int(payload.get("sub", 0)))
    if not user or not user.is_active or user.token_version != payload.get("tv"):
        return None
    return user


async def current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer), db: AsyncSession = Depends(get_db)
) -> User:
    if not creds:
        raise HTTPException(401, "Требуется вход")
    user = await user_from_token(creds.credentials, db)
    if not user:
        raise HTTPException(401, "Сеанс недействителен или истёк — войдите снова")
    return user


def require_roles(*roles: str):
    async def dep(user: User = Depends(current_user)) -> User:
        if user.role not in roles:
            raise HTTPException(403, f"Действие доступно только ролям: {', '.join(roles)}")
        return user

    return dep


def client_ip(request: Request) -> str:
    fwd = request.headers.get("x-real-ip") or request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    return fwd or (request.client.host if request.client else "?")


async def audit(user: User | None, action: str, request: Request | None = None, success: bool = True,
                **details) -> None:
    async with SessionLocal() as db:
        db.add(AuditLog(user_id=user.id if user else None, username=user.username if user else details.pop("username", ""),
                        action=action, ip=client_ip(request) if request else "", success=success, details=details))
        await db.commit()


class LoginLimiter:
    """Simple in-memory brute-force protection for the login endpoint."""

    def __init__(self) -> None:
        self.attempts: dict[str, deque] = defaultdict(deque)

    def check(self, key: str) -> None:
        q = self.attempts[key]
        cutoff = time.time() - settings.login_window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= settings.login_max_attempts:
            raise HTTPException(429, "Слишком много попыток входа, попробуйте позже")

    def fail(self, key: str) -> None:
        self.attempts[key].append(time.time())

    def reset(self, key: str) -> None:
        self.attempts.pop(key, None)


login_limiter = LoginLimiter()
