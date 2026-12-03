from __future__ import annotations

import logging
import secrets

from sqlalchemy import select

from .config import get_settings
from .db import SessionLocal
from .models import User
from .security import hash_password

log = logging.getLogger("cyberlab.seed")


async def seed_users() -> None:
    s = get_settings()
    accounts = [("red", "Red Operator", "red", s.red_password), ("blue", "Blue Defender", "blue", s.blue_password),
                ("admin", "Lab Administrator", "admin", s.admin_password)]
    async with SessionLocal() as db:
        for username, name, role, pw in (accounts if s.seed_demo_users else []):
            if not (await db.execute(select(User).where(User.username == username))).scalar_one_or_none():
                db.add(User(username=username, display_name=name, role=role, password_hash=hash_password(pw)))
                log.info("created demo account '%s' (%s)", username, role)
        # AI opponents: real accounts (so rounds, scores and progression work) that can never log in
        for username, name, role in (("ai_red", "AI · Red Team", "red"), ("ai_blue", "AI · Blue Team", "blue")):
            if not (await db.execute(select(User).where(User.username == username))).scalar_one_or_none():
                db.add(User(username=username, display_name=name, role=role, is_active=False,
                            password_hash=hash_password(secrets.token_urlsafe(32))))
        await db.commit()
