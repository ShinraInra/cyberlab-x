from __future__ import annotations

import math

from pydantic import BaseModel, Field

from .models import User


def level_for(xp: int) -> int:
    return 1 + int(math.sqrt(max(xp, 0) / 100))


def user_dict(u: User) -> dict:
    lvl = level_for(u.xp)
    return {"id": u.id, "username": u.username, "display_name": u.display_name, "role": u.role, "xp": u.xp,
            "level": lvl, "xp_level_start": (lvl - 1) ** 2 * 100, "xp_next_level": lvl ** 2 * 100,
            "wins": u.wins, "losses": u.losses, "draws": u.draws, "rating": u.rating, "is_active": u.is_active,
            "created_at": u.created_at.isoformat() if u.created_at else None}


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=40)
    password: str = Field(min_length=1, max_length=128)


class RegisterIn(BaseModel):
    username: str = Field(min_length=3, max_length=40, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=10, max_length=128)
    display_name: str = Field(min_length=1, max_length=60)
    role: str = Field(pattern=r"^(red|blue)$")


class PasswordIn(BaseModel):
    old_password: str
    new_password: str = Field(min_length=10, max_length=128)


class RoleIn(BaseModel):
    role: str = Field(pattern=r"^(red|blue)$")


class ProfileIn(BaseModel):
    display_name: str = Field(min_length=1, max_length=60)


class RoundStartIn(BaseModel):
    difficulty: str = Field("normal", pattern=r"^(easy|normal|hard)$")
    minutes: int = Field(30, ge=5, le=180)


class NodeIn(BaseModel):
    node: str = Field(max_length=20)


class ScanIn(NodeIn):
    nmap: bool = False


class BannerIn(NodeIn):
    port: int = Field(ge=1, le=65535)


class WebIn(NodeIn):
    path: str = Field(max_length=512)
    params: dict[str, str] = Field(default_factory=dict)


class LoginTestIn(NodeIn):
    service: str = Field(pattern=r"^(db|ftp)$")
    username: str = Field(max_length=64)
    password: str = Field(max_length=64)


class FindingIn(NodeIn):
    category: str = Field(max_length=20)
    evidence: str = Field(min_length=3, max_length=4000)


class EvidenceIn(BaseModel):
    title: str = Field(min_length=1, max_length=160)
    source: str = Field("manual", max_length=60)
    content: str = Field(min_length=1, max_length=20000)


class AckIn(BaseModel):
    status: str = Field("ack", pattern=r"^(ack|resolved)$")


class RemediateIn(BaseModel):
    action: str = Field(max_length=40)


class FirewallIn(NodeIn):
    port: int = Field(ge=0, le=65535)


class ServiceIn(NodeIn):
    port: int
    enabled: bool


class RuleIn(BaseModel):
    rule: str
    enabled: bool


class ToggleIn(BaseModel):
    enabled: bool


class BlockIn(BaseModel):
    alert_id: int


class IncidentIn(BaseModel):
    title: str = Field(min_length=3, max_length=160)
    severity: str = Field("medium", pattern=r"^(low|medium|high|critical)$")
    alert_ids: list[int] = Field(default_factory=list)
    notes: str = Field("", max_length=10000)


class IncidentPatch(BaseModel):
    status: str | None = Field(None, pattern=r"^(open|contained|closed)$")
    notes: str | None = Field(None, max_length=10000)


class TerminalIn(BaseModel):
    command: str = Field(max_length=1000)


class AdminUserIn(BaseModel):
    username: str = Field(min_length=3, max_length=40, pattern=r"^[a-zA-Z0-9_.-]+$")
    password: str = Field(min_length=10, max_length=128)
    display_name: str = Field(min_length=1, max_length=60)
    role: str = Field(pattern=r"^(red|blue|admin|teacher)$")


class AdminUserPatch(BaseModel):
    role: str | None = Field(None, pattern=r"^(red|blue|admin|teacher)$")
    is_active: bool | None = None
    password: str | None = Field(None, min_length=10, max_length=128)
    display_name: str | None = Field(None, max_length=60)


class SettingsIn(BaseModel):
    fog_of_war: bool
