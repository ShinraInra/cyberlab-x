"""Random mission generation and completion checks."""
from __future__ import annotations

import random

from .scenarios import CATALOG

RED_GENERIC = {
    "red:discover": ("Map the battlefield", "Run network discovery and identify every live host in 10.66.0.0/24.", "easy", 50),
    "red:inventory3": ("Service inventory", "Inventory services on at least 3 different hosts.", "easy", 60),
    "red:evidence3": ("Chain of custody", "Collect at least 3 pieces of evidence in the Evidence Locker.", "easy", 50),
    "red:stealth": ("Ghost operator", "Get your first accepted finding before Blue's IDS raises a port-scan alert.", "hard", 150),
    "red:three_findings": ("Triple threat", "Get 3 findings accepted in this round.", "medium", 120),
}
BLUE_GENERIC = {
    "blue:rules5": ("Tune the SIEM", "Enable at least 5 detection rules in the SOC Center.", "easy", 60),
    "blue:ack5": ("Alert triage", "Acknowledge at least 5 security alerts.", "easy", 60),
    "blue:waf": ("Shield the web tier", "Deploy the web application firewall in front of web-01.", "easy", 50),
    "blue:incident": ("Incident commander", "Open an incident from correlated alerts and document it.", "medium", 80),
    "blue:leakscan": ("Leak hunter", "Run a data-leak investigation scan against the web tier.", "easy", 40),
    "blue:audit_all": ("Full audit", "Audit all three production servers (web-01, db-01, test-01).", "medium", 90),
}


def generate(vuln_keys: list[str], rng: random.Random | None = None) -> list[dict]:
    rng = rng or random.Random()
    missions: list[dict] = []
    for key in vuln_keys:
        v = CATALOG[key]
        missions.append(dict(team="red", key=f"red:vuln:{key}", title=f"Prove: {v['category']} on {v['node']}",
                             description=v["red_hint"], difficulty=v["difficulty"], points=60))
        missions.append(dict(team="blue", key=f"blue:vuln:{key}", title=f"Fix: {v['category']} on {v['node']}",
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
