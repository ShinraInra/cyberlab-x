"""Random mission generation and completion checks."""
from __future__ import annotations

import random

from .scenarios import CATALOG

RED_GENERIC = {
    "red:discover": ("Карта поля боя", "Запустите обнаружение узлов и найдите все работающие узлы в 10.66.0.0/24.", "easy", 50),
    "red:inventory3": ("Перепись служб", "Просканируйте службы минимум на 3 разных узлах.", "easy", 60),
    "red:evidence3": ("Цепочка доказательств", "Сохраните минимум 3 доказательства в хранилище.", "easy", 50),
    "red:stealth": ("Призрак", "Сдайте первую находку раньше, чем IDS защиты заметит сканирование портов.", "hard", 150),
    "red:three_findings": ("Тройная угроза", "Сдайте 3 принятые находки за игру.", "medium", 120),
}
BLUE_GENERIC = {
    "blue:rules5": ("Настройка SIEM", "Включите минимум 5 правил обнаружения в SOC-центре.", "easy", 60),
    "blue:ack5": ("Разбор алертов", "Примите в работу минимум 5 алертов.", "easy", 60),
    "blue:waf": ("Щит для веба", "Включите WAF перед web-01.", "easy", 50),
    "blue:incident": ("Командир инцидента", "Откройте инцидент по связанным алертам и опишите его.", "medium", 80),
    "blue:leakscan": ("Охотник за утечками", "Проведите расследование утечек на веб-серверах.", "easy", 40),
    "blue:audit_all": ("Полный аудит", "Проведите аудит всех трёх серверов (web-01, db-01, test-01).", "medium", 90),
}


def generate(vuln_keys: list[str], rng: random.Random | None = None) -> list[dict]:
    rng = rng or random.Random()
    missions: list[dict] = []
    for key in vuln_keys:
        v = CATALOG[key]
        missions.append(dict(team="red", key=f"red:vuln:{key}", title=f"Докажите: {v['title']} ({v['node']})",
                             description=v["red_hint"], difficulty=v["difficulty"], points=60))
        missions.append(dict(team="blue", key=f"blue:vuln:{key}", title=f"Исправьте: {v['title']} ({v['node']})",
                             description=v["blue_hint"], difficulty=v["difficulty"], points=60))
    for pool, team, n in ((RED_GENERIC, "red", 3), (BLUE_GENERIC, "blue", 4)):
        for key in rng.sample(list(pool), n):
            title, desc, diff, pts = pool[key]
            missions.append(dict(team=team, key=key, title=title, description=desc, difficulty=diff, points=pts))
    return missions


def check(key: str, state: dict) -> str | None:
    """Return 'done' / 'failed' / None (still open)."""
    st = state.get("stats", {})
    vulns = state.get("vulns", {})
    if key.startswith("red:vuln:"):
        return "done" if vulns.get(key[9:], {}).get("captured") else (
            "failed" if vulns.get(key[9:], {}).get("remediated") else None)
    if key.startswith("blue:vuln:"):
        v = vulns.get(key[10:], {})
        return "done" if v.get("remediated") else None
    checks = {
        "red:discover": st.get("discover", 0) >= 1,
        "red:inventory3": len(st.get("scanned_nodes", [])) >= 3,
        "red:evidence3": st.get("evidence", 0) >= 3,
        "red:three_findings": st.get("findings_ok", 0) >= 3,
        "blue:rules5": sum(1 for v in state.get("rules", {}).values() if v) >= 5,
        "blue:ack5": st.get("acks", 0) >= 5,
        "blue:waf": bool(state.get("waf")),
        "blue:incident": st.get("incidents", 0) >= 1,
        "blue:leakscan": st.get("leakscan", 0) >= 1,
        "blue:audit_all": {"web-01", "db-01", "test-01"} <= set(st.get("audited", [])),
    }
    if key == "red:stealth":
        if st.get("findings_ok", 0) >= 1:
            return "done" if not st.get("first_finding_after_scan_alert") else "failed"
        return None
    return "done" if checks.get(key) else None
