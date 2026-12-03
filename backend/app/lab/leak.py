"""Data Leak Investigation: scan the web tier for published secrets (real HTTP requests)."""
from __future__ import annotations

import re

import httpx

from .detection import BLUE_AUDITOR_UA
from .gateway import GatewayBlocked, LabGateway

PATHS = [("web-01", 80, "/.env"), ("web-01", 80, "/backup/config.bak"), ("web-01", 80, "/backup/"),
         ("web-01", 80, "/.git/config"), ("web-01", 80, "/robots.txt"), ("test-01", 8080, "/files"),
         ("test-01", 8080, "/files/config.yml")]
PATTERNS = {
    "api_key": re.compile(r"(?i)(api[_-]?key|api_token|token)\s*[=:]\s*(\S+)"),
    "password": re.compile(r"(?i)(password|passwd|pwd)\s*[=:]\s*(\S+)"),
    "flag_like": re.compile(r"CLX\{[0-9a-f]{16}\}"),
    "private_ip": re.compile(r"\b10\.66\.0\.\d{1,3}\b"),
}
REVEALS = {"/.env": "web-env", "/backup/config.bak": "web-backup", "/files/config.yml": "test-perms"}


def mask(s: str) -> str:
    return s[:4] + "*" * max(0, len(s) - 8) + s[-4:] if len(s) > 8 else "****"


async def scan(gw: LabGateway) -> list[dict]:
    results = []
    for node, port, path in PATHS:
        item = {"target": f"{node}:{port}{path}", "node": node, "path": path, "status": None, "secrets": [],
                "reveals": None}
        try:
            r = await gw.http(node, port, "GET", path, {}, team="blue", user_agent=BLUE_AUDITOR_UA + "/1.0")
            item["status"] = r["status"]
            if r["status"] == 200:
                for name, pat in PATTERNS.items():
                    for m in pat.finditer(r["body"]):
                        val = m.group(m.lastindex or 0) if m.lastindex else m.group(0)
                        item["secrets"].append({"type": name, "value": mask(val) if name != "private_ip" else val})
                if item["secrets"] and path in REVEALS:
                    item["reveals"] = REVEALS[path]
        except (GatewayBlocked, httpx.HTTPError) as exc:
            item["error"] = str(exc)
        results.append(item)
    return results
