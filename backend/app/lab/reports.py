"""Round report generation (JSON + Markdown)."""
from __future__ import annotations

from sqlalchemy import func, select

from ..models import Alert, Event, Finding, Mission, Round, ScoreEntry, User
from .scenarios import CATALOG


def _iso(dt):
    return dt.isoformat() if dt else None


async def build_report(db, rnd: Round, reason: str) -> dict:
    state = rnd.state or {}
    red = await db.get(User, rnd.red_user_id) if rnd.red_user_id else None
    blue = await db.get(User, rnd.blue_user_id) if rnd.blue_user_id else None
    vulns = []
    for key, v in state.get("vulns", {}).items():
        spec = CATALOG[key]
        outcome = ("exploited then fixed" if v["captured"] and v["remediated"] else "exploited" if v["captured"]
                   else "fixed before exploitation" if v["remediated"] else "open (undetected)")
        vulns.append({"key": key, "node": spec["node"], "title": spec["title"], "severity": spec["severity"],
                      "category": spec["category"], "outcome": outcome, "identified_by_blue": v["blue_found"],
                      "fix": spec["fix"]})
    alerts_by_rule = dict((await db.execute(select(Alert.rule, func.count(Alert.id)).where(Alert.round_id == rnd.id)
                                            .group_by(Alert.rule))).all())
    acked = (await db.execute(select(func.count(Alert.id)).where(Alert.round_id == rnd.id, Alert.status != "new"))).scalar()
    findings = (await db.execute(select(Finding).where(Finding.round_id == rnd.id))).scalars().all()
    missions = (await db.execute(select(Mission).where(Mission.round_id == rnd.id))).scalars().all()
    scores = (await db.execute(select(ScoreEntry).where(ScoreEntry.round_id == rnd.id).order_by(ScoreEntry.ts))).scalars().all()
    events = (await db.execute(select(func.count(Event.id)).where(Event.round_id == rnd.id))).scalar()
    open_items = [v for v in vulns if v["outcome"] in ("exploited", "open (undetected)")]
    return {
        "round_id": rnd.id, "reason": reason, "difficulty": rnd.difficulty,
        "started_at": _iso(rnd.started_at), "ended_at": _iso(rnd.ended_at),
        "winner": rnd.winner, "scores": {"red": rnd.red_score, "blue": rnd.blue_score},
        "players": {"red": red.display_name if red else None, "blue": blue.display_name if blue else None},
        "vulnerabilities": vulns,
        "findings": [{"node": f.node, "category": f.category, "status": f.status, "points": f.points,
                      "ts": _iso(f.created_at)} for f in findings],
        "alerts": {"by_rule": alerts_by_rule, "total": sum(alerts_by_rule.values()), "acknowledged": acked},
        "missions": [{"team": m.team, "title": m.title, "status": m.status, "points": m.points} for m in missions],
        "score_timeline": [{"ts": _iso(s.ts), "team": s.team, "points": s.points, "reason": s.reason} for s in scores],
        "events_total": events,
        "recommendations": [f"[{v['severity'].upper()}] {v['node']}: {v['title']} -> {v['fix']}" for v in open_items]
        or ["Все уязвимости сценария исправлены. Держите правила обнаружения включёнными и регулярно повторяйте аудит."],
    }


def report_markdown(r: dict) -> str:
    lines = [f"# CYBERLAB X - Round #{r['round_id']} report", "",
             f"- Difficulty: **{r['difficulty']}**", f"- Started: {r['started_at']}", f"- Ended: {r['ended_at']} ({r['reason']})",
             f"- Red Team: {r['players']['red']} - **{r['scores']['red']}** pts",
             f"- Blue Team: {r['players']['blue']} - **{r['scores']['blue']}** pts",
             f"- Winner: **{(r['winner'] or '-').upper()}**", "", "## Vulnerabilities", "",
             "| Node | Severity | Issue | Outcome | Identified by Blue |", "|---|---|---|---|---|"]
    for v in r["vulnerabilities"]:
        lines.append(f"| {v['node']} | {v['severity']} | {v['title']} | {v['outcome']} | {'yes' if v['identified_by_blue'] else 'no'} |")
    lines += ["", "## Detection", "", f"Alerts: {r['alerts']['total']} (acknowledged: {r['alerts']['acknowledged']})", ""]
    for rule, n in r["alerts"]["by_rule"].items():
        lines.append(f"- {rule}: {n}")
    lines += ["", "## Missions", ""]
    for m in r["missions"]:
        lines.append(f"- [{'x' if m['status'] == 'done' else ' '}] ({m['team']}) {m['title']} - {m['status']}")
    lines += ["", "## Recommendations", ""] + [f"- {x}" for x in r["recommendations"]]
    return "\n".join(lines) + "\n"
