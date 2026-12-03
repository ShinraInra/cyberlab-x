from __future__ import annotations

import logging
import secrets
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

log = logging.getLogger("cyberlab")


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "CYBERLAB X"
    database_url: str = "sqlite+aiosqlite:///./cyberlab.db"
    jwt_secret: str = ""
    jwt_ttl_minutes: int = 720
    # docker  -> lab nodes are separate containers on an internal network
    # embedded -> lab nodes run in-process on 127.66.0.X (dev / tests / no Docker)
    lab_mode: str = "embedded"
    lab_control_token: str = ""
    allow_registration: bool = True
    cors_origins: str = ""  # comma separated, empty = same-origin only (served via nginx)
    round_minutes: int = 30
    use_nmap: bool = True
    zap_url: str = ""  # e.g. http://10.66.0.60:8090 (compose profile "zap")
    zap_api_key: str = ""
    wazuh_syslog: str = ""  # informational: host:port the collector forwards to
    seed_demo_users: bool = True
    red_password: str = "RedTeam!2026"
    blue_password: str = "BlueTeam!2026"
    admin_password: str = "Admin!2026"
    login_max_attempts: int = 8
    login_window_seconds: int = 300


@lru_cache
def get_settings() -> Settings:
    s = Settings()
    if not s.jwt_secret:
        s.jwt_secret = secrets.token_urlsafe(48)
        log.warning("JWT_SECRET not set: generated an ephemeral secret (sessions reset on restart)")
    if not s.lab_control_token:
        s.lab_control_token = secrets.token_urlsafe(32)
        if s.lab_mode == "docker":
            log.error("LAB_CONTROL_TOKEN must be shared with lab containers in docker mode!")
    return s
