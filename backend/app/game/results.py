"""Match result + replay data built from what was persisted in the database."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select

from ..lab.detection import RULES
from ..lab.scenarios import CATALOG
from ..models import AIDecision, Alert, CtfSubmission, Event, Finding, GameSession, Round, ScoreEntry, User
from .kb import RULE_TITLES_RU, SEV_RU, VULN_KB


def _iso(dt):
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def _secs(a, b) -> int | None:
    if not a or not b:
        return None
    a = a if a.tzinfo else a.replace(tzinfo=timezone.utc)
    b = b if b.tzinfo else b.replace(tzinfo=timezone.utc)
    return max(0, int((b - a).total_seconds()))


def _grade(x: float) -> str:
    return "A" if x >= 85 else "B" if x >= 70 else "C" if x >= 55 else "D" if x >= 40 else "F"


async def session_for_round(db, round_id: int) -> GameSession | None:
    return (await db.execute(select(GameSession).where(GameSession.round_id == round_id))).scalars().first()


async def build_result(db, rnd: Round) -> dict:
    state = rnd.state or {}
    gs = await session_for_round(db, rnd.id)
    start = rnd.started_at
    identify = {}
    for ev in (await db.execute(select(Event).where(Event.round_id == rnd.id, Event.kind == "identify"))).scalars():
        k = (ev.data or {}).get("key")
        if k and k not in identify:
            identify[k] = ev.ts
    from ..models import RoundVuln
    rvs = {rv.key: rv for rv in (await db.execute(select(RoundVuln).where(RoundVuln.round_id == rnd.id,
                                                                            RoundVuln.active.is_(True)))).scalars()}
    vulns = []
    for key, v in state.get("vulns", {}).items():
        rv = rvs.get(key)
        vulns.append({
            "key": key, "title": VULN_KB[key]["name"], "node": CATALOG[key]["node"],
            "severity": CATALOG[key]["severity"], "severity_ru": SEV_RU[CATALOG[key]["severity"]],
            "captured": v["captured"], "remediated": v["remediated"], "identified": v["blue_found"],
            "exploit_after_s": _secs(start, rv.captured_at) if rv else None,
            "detect_after_s": _secs(start, identify.get(key)),
            "fix_after_s": _secs(start, rv.remediated_at) if rv else None,
            "fix_after_detect_s": _secs(identify.get(key), rv.remediated_at) if rv else None,
            "fixed_before_exploit": v["remediated"] and not v["captured"],
        })
    alerts = (await db.execute(select(Alert).where(Alert.round_id == rnd.id).order_by(Alert.id))).scalars().all()
    total = len(vulns) or 1
    captured = sum(v["captured"] for v in vulns)
    fixed = sum(v["remediated"] for v in vulns)
    fixed_first = sum(v["fixed_before_exploit"] for v in vulns)
    identified = sum(v["identified"] for v in vulns)
    acked = [a for a in alerts if a.status != "new"]
    missed_alerts = [a for a in alerts if a.status == "new"]
    undetected_exploits = [v for v in vulns if v["captured"] and not v["identified"]]
    ack_times = [_secs(a.ts, a.acked_at) for a in acked if a.acked_at]
    det = [v["detect_after_s"] for v in vulns if v["detect_after_s"] is not None]
    fix = [v["fix_after_detect_s"] for v in vulns if v["fix_after_detect_s"] is not None]
    first_alert = _secs(start, alerts[0].ts) if alerts else None
    red_perf = 100 * captured / total
    blue_perf = 100 * (0.55 * fixed_first / total + 0.3 * identified / total
                       + 0.15 * (len(acked) / len(alerts) if alerts else 1.0))
    red_u = await db.get(User, rnd.red_user_id) if rnd.red_user_id else None
    blue_u = await db.get(User, rnd.blue_user_id) if rnd.blue_user_id else None
    decisions = (await db.execute(select(AIDecision).where(AIDecision.round_id == rnd.id))).scalars().all()
    ai = None
    if decisions:
        ai = {"side": decisions[0].side, "level": decisions[0].level, "decisions": len(decisions),
              "successful": sum(d.success for d in decisions), "mistakes": sum(d.mistake for d in decisions)}
    ctf = None
    if gs and gs.mode == "ctf":
        subs = (await db.execute(select(CtfSubmission).where(CtfSubmission.round_id == rnd.id)
                                 .order_by(CtfSubmission.id))).scalars().all()
        ctf = {"solved": sum(s.correct for s in subs), "attempts": len(subs),
               "challenges": len([k for k, v in state.get("vulns", {}).items() if CATALOG[k]["evidence"] == "flag"]),
               "points": sum(s.points for s in subs if s.correct)}
    # recommendations: real outcome -> KB advice
    rec = []
    for v in sorted(vulns, key=lambda v: ["critical", "high", "medium", "low"].index(v["severity"])):
        if v["captured"] and not v["remediated"]:
            rec.append(f"{v['title']} ({v['node']}) была эксплуатирована и осталась открытой: {VULN_KB[v['key']]['fix'][0]}")
        elif not v["identified"] and not v["remediated"]:
            rec.append(f"{v['title']} ({v['node']}) так и не была обнаружена. {VULN_KB[v['key']]['detect']}")
    rules = state.get("rules", {})
    off = [r for r, spec in RULES.items() if not rules.get(r, spec["default"]) and not spec.get("locked")]
    if off and (gs is None or gs.mode != "ctf"):
        rec.append("Правила обнаружения были выключены: " + ", ".join(RULE_TITLES_RU.get(r, r) for r in off)
                   + ". Включайте их в начале раунда.")
    if missed_alerts:
        rec.append(f"Не разобрано алертов: {len(missed_alerts)}. Разбор алертов раскрывает атакуемые уязвимости.")
    if undetected_exploits:
        rec.append(f"Атакующий использовал {len(undetected_exploits)} уязв. незамеченным — нужен мониторинг этих векторов.")
    if captured == 0 and (gs is None or gs.mode != "training"):
        rec.append("Атакующий ничего не захватил. Атакующей стороне: начинайте со сканирования версий и robots.txt.")
    if not rec:
        rec.append("Отличная работа: все проблемы закрыты и обнаружены. Повторите на более высокой сложности.")
    findings = (await db.execute(select(Finding).where(Finding.round_id == rnd.id))).scalars().all()
    return {
        "round_id": rnd.id, "session_id": gs.id if gs else None, "mode": gs.mode if gs else "cyber_war",
        "status": rnd.status, "difficulty": rnd.difficulty, "winner": rnd.winner,
        "reason": (rnd.report or {}).get("reason"),
        "started_at": _iso(rnd.started_at), "ended_at": _iso(rnd.ended_at),
        "duration_s": _secs(rnd.started_at, rnd.ended_at),
        "scores": {"red": rnd.red_score, "blue": rnd.blue_score},
        "players": {"red": red_u.display_name if red_u else None, "blue": blue_u.display_name if blue_u else None},
        "ai": ai, "ctf": ctf,
        "vulns": vulns,
        "summary": {
            "total": len(vulns), "exploited": captured, "fixed": fixed, "fixed_before_exploit": fixed_first,
            "identified": identified, "alerts": len(alerts), "alerts_acked": len(acked),
            "missed_alerts": len(missed_alerts), "undetected_exploits": len(undetected_exploits),
            "findings_rejected": sum(f.status == "rejected" for f in findings),
            "first_alert_s": first_alert,
            "avg_detect_s": round(sum(det) / len(det)) if det else None,
            "avg_fix_after_detect_s": round(sum(fix) / len(fix)) if fix else None,
            "avg_ack_s": round(sum(ack_times) / len(ack_times)) if ack_times else None,
        },
        "grades": {"red": {"score": round(red_perf), "grade": _grade(red_perf)},
                   "blue": {"score": round(blue_perf), "grade": _grade(blue_perf)}},
        "missed": [{"id": a.id, "title": a.title, "severity": a.severity, "node": a.node, "ts": _iso(a.ts)}
                   for a in missed_alerts[:20]],
        "recommendations": rec,
    }


async def build_replay(db, rnd: Round) -> dict:
    items = []
    names = {u.id: u.display_name for u in (await db.execute(select(User))).scalars()}
    for e in (await db.execute(select(Event).where(Event.round_id == rnd.id).order_by(Event.id))).scalars():
        lane = "red" if e.team == "red" else "blue" if e.team == "blue" else "lab" if e.team == "lab" else "system"
        items.append({"ts": _iso(e.ts), "lane": lane, "kind": e.kind, "severity": e.severity, "node": e.node,
                      "title": e.title, "actor": names.get(e.actor_id) if e.actor_id else None})
    for a in (await db.execute(select(Alert).where(Alert.round_id == rnd.id))).scalars():
        items.append({"ts": _iso(a.ts), "lane": "blue", "kind": "alert", "severity": a.severity, "node": a.node,
                      "title": f"IDS: {a.title}" + (" — не разобран" if a.status == "new" else ""),
                      "missed": a.status == "new"})
    for d in (await db.execute(select(AIDecision).where(AIDecision.round_id == rnd.id))).scalars():
        items.append({"ts": _iso(d.ts), "lane": d.side, "kind": "ai_decision", "severity": "info",
                      "node": d.target if d.target in CATALOG_NODES else None,
                      "title": f"ИИ: {d.action} → {d.target}", "detail": f"{d.reasoning} Итог: {d.outcome}",
                      "mistake": d.mistake, "success": d.success})
    scores = []
    red = blue = 0
    for s in (await db.execute(select(ScoreEntry).where(ScoreEntry.round_id == rnd.id).order_by(ScoreEntry.ts))).scalars():
        red += s.points if s.team == "red" else 0
        blue += s.points if s.team == "blue" else 0
        scores.append({"ts": _iso(s.ts), "team": s.team, "points": s.points, "reason": s.reason, "red": red, "blue": blue})
    items.sort(key=lambda x: x["ts"] or "")
    return {"round_id": rnd.id, "started_at": _iso(rnd.started_at),
            "ended_at": _iso(rnd.ended_at or datetime.now(timezone.utc)), "items": items, "scores": scores,
            "result": await build_result(db, rnd)}


CATALOG_NODES = {"web-01", "db-01", "test-01", "hp-01", "mon-01", "fw-01"}
