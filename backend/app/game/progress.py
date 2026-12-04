"""Player progression: ranks, achievements, lessons + quizzes, monthly seasons, daily challenge,
profile statistics (strong / weak topics). Every number is computed from real games in the database."""
from __future__ import annotations

import hashlib
import random
from collections import defaultdict
from datetime import date, datetime, timezone

from sqlalchemy import select

from ..hub import hub
from ..lab.engine import iso
from ..lab.scenarios import CATALOG
from ..models import (Achievement, Alert, CtfSubmission, GameSession, LessonProgress, Round, RoundVuln, User)
from .kb import VULN_KB

# ------------------------------------------------------------------ ranks
RANKS = [
    (0, "Стажёр"), (200, "Младший аналитик"), (600, "Аналитик"), (1200, "Специалист"),
    (2500, "Старший специалист"), (4000, "Эксперт"), (6000, "Элита"),
]


def rank_for(xp: int) -> dict:
    idx = max(i for i, (need, _) in enumerate(RANKS) if xp >= need)
    need, title = RANKS[idx]
    nxt = RANKS[idx + 1] if idx + 1 < len(RANKS) else None
    return {"level": idx + 1, "title": title, "xp": xp, "from": need,
            "next": nxt[0] if nxt else None, "next_title": nxt[1] if nxt else None,
            "progress": 100 if not nxt else round(100 * (xp - need) / (nxt[0] - need))}


# ------------------------------------------------------------------ achievements
ACHIEVEMENTS: dict[str, dict] = {
    "first_blood": dict(title="Первая кровь", desc="Первый успешный взлом: захвачен флаг или подтверждена уязвимость.", xp=50, icon="droplet"),
    "invisible": dict(title="Невидимка", desc="Взлом в игре с защитником, на который система обнаружения не подняла ни одного алерта.", xp=150, icon="eye-off"),
    "wall": dict(title="Стена", desc="Защита: игра против соперника длилась не меньше 5 минут, и не было ни одного взлома.", xp=150, icon="shield"),
    "first_win": dict(title="Первая победа", desc="Победа в Cyber War или против ИИ.", xp=50, icon="trophy"),
    "ai_slayer": dict(title="Укротитель ИИ", desc="Победа над ИИ уровня «Эксперт».", xp=200, icon="bot"),
    "quick_fix": dict(title="Быстрый патч", desc="Исправить 3 уязвимости до того, как их взломали, за одну игру.", xp=100, icon="wrench"),
    "veteran": dict(title="Ветеран", desc="Сыграть 10 игр.", xp=100, icon="medal"),
    "ctf_hunter": dict(title="Охотник за флагами", desc="Сдать 5 правильных флагов в CTF или задании дня.", xp=100, icon="flag"),
    "daily": dict(title="Разминка", desc="Решить задание дня.", xp=30, icon="calendar"),
    "daily_3": dict(title="Три дня подряд", desc="Решать задание дня три дня подряд.", xp=120, icon="flame"),
    "scholar": dict(title="Отличник", desc="Сдать тесты по 5 урокам.", xp=100, icon="book"),
    "professor": dict(title="Профессор", desc="Сдать тесты по всем урокам учебника.", xp=250, icon="graduation"),
    "champion": dict(title="Чемпион", desc="Выиграть турнир.", xp=300, icon="crown"),
}


async def award(db, user_id: int | None, key: str, round_id: int | None = None) -> bool:
    if not user_id or key not in ACHIEVEMENTS:
        return False
    exists = (await db.execute(select(Achievement).where(Achievement.user_id == user_id, Achievement.key == key))).scalars().first()
    if exists:
        return False
    u = await db.get(User, user_id)
    if not u or u.username.startswith("ai_"):
        return False
    a = ACHIEVEMENTS[key]
    db.add(Achievement(user_id=user_id, key=key, round_id=round_id))
    u.xp += a["xp"]
    await db.commit()
    await hub.send_user(user_id, {"type": "achievement", "key": key, "title": a["title"], "desc": a["desc"], "xp": a["xp"]})
    return True


def _aware(dt: datetime | None) -> datetime | None:
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


async def _games_played(db, user_id: int) -> int:
    rows = (await db.execute(select(GameSession).where(GameSession.status == "finished"))).scalars().all()
    return sum(1 for g in rows if user_id in (g.red_user_id, g.blue_user_id))


async def check_round(db, round_id: int) -> None:
    """Called after every finished round: evaluates round-based achievements for both players."""
    rnd = await db.get(Round, round_id)
    gs = (await db.execute(select(GameSession).where(GameSession.round_id == round_id))).scalars().first()
    if not rnd:
        return
    mode = gs.mode if gs else "cyber_war"
    vulns = (rnd.state or {}).get("vulns", {})
    rvs = {rv.key: rv for rv in (await db.execute(select(RoundVuln).where(RoundVuln.round_id == round_id,
                                                                          RoundVuln.active.is_(True)))).scalars()}
    alerts = (await db.execute(select(Alert).where(Alert.round_id == round_id))).scalars().all()
    captured = [k for k, v in vulns.items() if v.get("captured")]
    duel = mode in ("cyber_war", "pvai") and rnd.red_user_id and rnd.blue_user_id
    red, blue = rnd.red_user_id, rnd.blue_user_id

    if captured:
        await award(db, red, "first_blood", round_id)
    if duel and captured:
        for k in captured:
            rv = rvs.get(k)
            cap = _aware(rv.captured_at) if rv else None
            node = CATALOG[k]["node"]
            if cap and not any(a.node == node and (_aware(a.ts) - cap).total_seconds() < 10 for a in alerts):
                await award(db, red, "invisible", round_id)
                break
    if duel:
        start, end = _aware(rnd.started_at), _aware(rnd.ended_at)
        if not captured and start and end and (end - start).total_seconds() >= 300:
            await award(db, blue, "wall", round_id)
        winner_id = red if rnd.winner == "red" else blue if rnd.winner == "blue" else None
        if winner_id:
            await award(db, winner_id, "first_win", round_id)
            if mode == "pvai" and gs and gs.ai_level == "expert":
                await award(db, winner_id, "ai_slayer", round_id)
        if sum(1 for v in vulns.values() if v.get("remediated") and not v.get("captured")) >= 3:
            await award(db, blue, "quick_fix", round_id)
    # practice for a lesson: training game started from the textbook
    if gs and mode == "training" and red:
        for k in captured:
            lp = (await db.execute(select(LessonProgress).where(LessonProgress.user_id == red,
                                                                LessonProgress.lesson == k))).scalars().first()
            if lp:
                lp.practiced = True
        await db.commit()
    for uid in {red, blue} - {None}:
        if await _games_played(db, uid) >= 10:
            await award(db, uid, "veteran", round_id)


async def on_flag(db, user_id: int, round_id: int | None, daily: bool) -> None:
    n = len((await db.execute(select(CtfSubmission).where(CtfSubmission.user_id == user_id,
                                                          CtfSubmission.correct.is_(True)))).scalars().all())
    await award(db, user_id, "first_blood", round_id)
    if n >= 5:
        await award(db, user_id, "ctf_hunter", round_id)
    if daily:
        await award(db, user_id, "daily", round_id)
        days = {d for d, _ in await daily_solves(db, user_id)}
        today = datetime.now(timezone.utc).date()
        if all(date.fromordinal(today.toordinal() - i) in days for i in range(3)):
            await award(db, user_id, "daily_3", round_id)


# ------------------------------------------------------------------ lessons + quizzes
NODES_RU = ["web-01", "db-01", "test-01", "mon-01"]
LESSON_ORDER = sorted(CATALOG, key=lambda k: (CATALOG[k]["difficulty"] != "easy", CATALOG[k]["node"], k))


def _options(key: str, field, correct: str, salt: str) -> list[str]:
    rng = random.Random(hashlib.sha256(f"{key}:{salt}".encode()).hexdigest())
    pool = sorted({field(k) for k in CATALOG if k != key and field(k) != correct})
    opts = rng.sample(pool, min(3, len(pool))) + [correct]
    rng.shuffle(opts)
    return opts


def quiz_for(key: str) -> list[dict]:
    """Questions are built from the knowledge base; the correct answer index never leaves the server."""
    kb = VULN_KB[key]
    name = kb["name"]
    qs = [
        ("risk", f"Чем опасна уязвимость «{name}»?", lambda k: VULN_KB[k]["risk"]),
        ("detect", f"Как защитник может заметить атаку «{name}»?", lambda k: VULN_KB[k]["detect"]),
        ("fix", f"Какое исправление правильно устраняет «{name}»?", lambda k: VULN_KB[k]["fix"][0]),
        ("what", "Какое описание подходит к этой уязвимости?", lambda k: VULN_KB[k]["what"]),
    ]
    out = []
    for qid, text, field in qs:
        correct = field(key)
        opts = _options(key, field, correct, qid)
        out.append({"id": qid, "question": text, "options": opts, "_answer": opts.index(correct)})
    node_opts = NODES_RU[:]
    random.Random(key).shuffle(node_opts)
    out.append({"id": "node", "question": f"На каком сервере учебной лаборатории находится «{name}»?",
                "options": node_opts, "_answer": node_opts.index(CATALOG[key]["node"])})
    return out


PASS_SHARE = 0.8


def public_quiz(key: str) -> list[dict]:
    return [{k: v for k, v in q.items() if not k.startswith("_")} for q in quiz_for(key)]


def grade_quiz(key: str, answers: dict[str, int]) -> dict:
    qs = quiz_for(key)
    details = []
    for q in qs:
        ok = answers.get(q["id"]) == q["_answer"]
        details.append({"id": q["id"], "correct": ok, "right_option": q["_answer"]})
    score = sum(d["correct"] for d in details)
    passed = score >= round(PASS_SHARE * len(qs))
    if not passed:  # the right answers are revealed only after the test is passed
        for d in details:
            d.pop("right_option")
    return {"score": score, "total": len(qs), "passed": passed, "details": details}


def lesson_card(key: str) -> dict:
    kb, spec = VULN_KB[key], CATALOG[key]
    return {"key": key, "title": kb["name"], "node": spec["node"], "category": spec["category"],
            "category_ru": CAT_RU.get(spec["category"], spec["category"]),
            "difficulty": "легко" if spec["difficulty"] == "easy" else "средне", "severity": spec["severity"]}


def lesson_full(key: str) -> dict:
    kb = VULN_KB[key]
    return lesson_card(key) | {"what": kb["what"], "risk": kb["risk"], "detect": kb["detect"], "fix": kb["fix"],
                               "harden": kb["harden"], "red_hint": kb["red_hint"], "blue_hint": kb["blue_hint"],
                               "quiz": public_quiz(key)}


# ------------------------------------------------------------------ topics
CAT_RU = {
    "sqli": "SQL-инъекции", "xss": "XSS (внедрение скриптов)", "authz": "ошибки авторизации (IDOR)",
    "secret-leak": "утечки секретов", "outdated": "устаревшее ПО", "weak-auth": "слабые пароли и вход без пароля",
    "exposure": "открытые наружу сервисы", "permissions": "права доступа к файлам",
}


async def _user_games(db, user_id: int) -> list[tuple[GameSession | None, Round]]:
    rounds = (await db.execute(select(Round).where(Round.status == "finished").order_by(Round.id))).scalars().all()
    sessions = {g.round_id: g for g in (await db.execute(select(GameSession))).scalars()}
    return [(sessions.get(r.id), r) for r in rounds if user_id in (r.red_user_id, r.blue_user_id)]


async def topic_stats(db, user_id: int, games=None) -> dict:
    games = games if games is not None else await _user_games(db, user_id)
    red = defaultdict(lambda: {"seen": 0, "exploited": 0})
    blue = defaultdict(lambda: {"seen": 0, "fixed_first": 0, "missed": 0, "detected": 0})
    for gs, r in games:
        vulns = (r.state or {}).get("vulns", {})
        side = "red" if r.red_user_id == user_id else "blue"
        for k, v in vulns.items():
            cat = CATALOG[k]["category"]
            if side == "red":
                red[cat]["seen"] += 1
                red[cat]["exploited"] += bool(v.get("captured"))
            elif r.red_user_id:  # blue topics only count when someone attacked
                blue[cat]["seen"] += 1
                blue[cat]["fixed_first"] += bool(v.get("remediated") and not v.get("captured"))
                blue[cat]["missed"] += bool(v.get("captured"))
                blue[cat]["detected"] += bool(v.get("blue_found"))
    strong, weak = [], []
    for cat, s in red.items():
        if s["seen"] >= 2:
            share = s["exploited"] / s["seen"]
            if share >= 0.6:
                strong.append(f"Атака: хорошо находите {CAT_RU.get(cat, cat)} ({s['exploited']} из {s['seen']})")
            elif share <= 0.25:
                weak.append(f"Атака: редко находите {CAT_RU.get(cat, cat)} ({s['exploited']} из {s['seen']})")
    for cat, s in blue.items():
        if s["seen"] >= 2:
            if s["missed"] / s["seen"] >= 0.5:
                weak.append(f"Защита: часто пропускаете {CAT_RU.get(cat, cat)} — взломано {s['missed']} из {s['seen']}")
            elif s["fixed_first"] / s["seen"] >= 0.6:
                strong.append(f"Защита: уверенно закрываете {CAT_RU.get(cat, cat)} ({s['fixed_first']} из {s['seen']} до взлома)")
    return {"red": [{"category": c, "title": CAT_RU.get(c, c)} | s for c, s in sorted(red.items())],
            "blue": [{"category": c, "title": CAT_RU.get(c, c)} | s for c, s in sorted(blue.items())],
            "strong": strong, "weak": weak,
            "enough_data": bool(strong or weak),
            "note": None if (strong or weak) else "Недостаточно данных: тема оценивается, когда встретилась вам хотя бы в 2 играх."}


# ------------------------------------------------------------------ season (monthly rating)
SEASON_RULES = [
    "Победа в Cyber War: +30", "Победа над ИИ: +10 / +15 / +20 / +25 (по уровню ИИ)", "Ничья: +10",
    "Любая завершённая игра с соперником: +5", "Флаг в CTF или задании дня: очки флага / 10", "Сданный урок: +15",
]
AI_WIN = {"beginner": 10, "intermediate": 15, "advanced": 20, "expert": 25}


def month_key(dt: datetime | None) -> str | None:
    dt = _aware(dt)
    return f"{dt.year:04d}-{dt.month:02d}" if dt else None


async def season_table(db, month: str) -> list[dict]:
    pts: dict[int, dict] = defaultdict(lambda: {"points": 0, "games": 0, "wins": 0, "flags": 0, "lessons": 0})
    for gs in (await db.execute(select(GameSession).where(GameSession.status == "finished"))).scalars():
        if month_key(gs.created_at) != month or gs.mode not in ("cyber_war", "pvai"):
            continue
        winner = (gs.result or {}).get("winner")
        for side, uid in (("red", gs.red_user_id), ("blue", gs.blue_user_id)):
            if not uid or (gs.ai_side == side):
                continue
            p = pts[uid]
            p["games"] += 1
            p["points"] += 5
            if winner == side:
                p["wins"] += 1
                p["points"] += 30 if gs.mode == "cyber_war" else AI_WIN.get(gs.ai_level or "", 10)
            elif winner == "draw":
                p["points"] += 10
    for s in (await db.execute(select(CtfSubmission).where(CtfSubmission.correct.is_(True)))).scalars():
        if month_key(s.ts) == month:
            pts[s.user_id]["points"] += s.points // 10
            pts[s.user_id]["flags"] += 1
    for lp in (await db.execute(select(LessonProgress).where(LessonProgress.passed.is_(True)))).scalars():
        if month_key(lp.ts) == month:
            pts[lp.user_id]["points"] += 15
            pts[lp.user_id]["lessons"] += 1
    users = {u.id: u for u in (await db.execute(select(User))).scalars()}
    rows = [{"user_id": uid, "user": users[uid].display_name, "rank": rank_for(users[uid].xp)["title"]} | p
            for uid, p in pts.items() if uid in users and not users[uid].username.startswith("ai_")]
    rows.sort(key=lambda r: (-r["points"], -r["wins"], r["user"]))
    for i, r in enumerate(rows):
        r["place"] = i + 1
    return rows


# ------------------------------------------------------------------ daily challenge
def daily_key(day: date | None = None) -> str:
    day = day or datetime.now(timezone.utc).date()
    keys = sorted(k for k, v in CATALOG.items() if v["evidence"] == "flag")
    return keys[int(hashlib.sha256(f"cyberlab-daily-{day.isoformat()}".encode()).hexdigest(), 16) % len(keys)]


async def daily_solves(db, user_id: int | None = None) -> list[tuple[date, dict]]:
    """(day, info) for every correct flag submitted in a daily-challenge session."""
    daily = {g.id: g for g in (await db.execute(select(GameSession).where(GameSession.mode == "daily"))).scalars()}
    q = select(CtfSubmission).where(CtfSubmission.correct.is_(True))
    if user_id:
        q = q.where(CtfSubmission.user_id == user_id)
    out = []
    for s in (await db.execute(q.order_by(CtfSubmission.id))).scalars():
        g = daily.get(s.session_id)
        if not g:
            continue
        start, ts = _aware(g.created_at), _aware(s.ts)
        out.append((start.date(), {"user_id": s.user_id, "seconds": int((ts - start).total_seconds()),
                                   "ts": iso(ts), "challenge": s.challenge}))
    return out


# ------------------------------------------------------------------ profile
async def profile(db, user: User) -> dict:
    games = await _user_games(db, user.id)
    history, graph = [], []
    by_mode: dict[str, int] = defaultdict(int)
    w = l = d = 0
    for gs, r in games:
        side = "red" if r.red_user_id == user.id else "blue"
        mode = gs.mode if gs else "cyber_war"
        by_mode[mode] += 1
        res = "win" if r.winner == side else "draw" if r.winner == "draw" else "loss"
        has_opp = bool(r.red_user_id and r.blue_user_id)
        if has_opp:
            w += res == "win"
            l += res == "loss"
            d += res == "draw"
        score = r.red_score if side == "red" else r.blue_score
        item = {"round_id": r.id, "mode": mode, "side": side, "result": res if has_opp else "solo",
                "score": score, "opp_score": r.blue_score if side == "red" else r.red_score,
                "date": iso(r.started_at), "ai_level": gs.ai_level if gs else None, "difficulty": r.difficulty}
        history.append(item)
    for i, h in enumerate(history):
        graph.append({"n": i + 1, "date": (h["date"] or "")[:10], "score": h["score"],
                      "wins": sum(1 for x in history[: i + 1] if x["result"] == "win")})
    ach = {a.key: a for a in (await db.execute(select(Achievement).where(Achievement.user_id == user.id))).scalars()}
    lessons = (await db.execute(select(LessonProgress).where(LessonProgress.user_id == user.id))).scalars().all()
    flags = (await db.execute(select(CtfSubmission).where(CtfSubmission.user_id == user.id,
                                                          CtfSubmission.correct.is_(True)))).scalars().all()
    return {
        "user": {"id": user.id, "display_name": user.display_name, "username": user.username, "role": user.role,
                 "rating": user.rating, "created_at": iso(user.created_at)},
        "rank": rank_for(user.xp),
        "totals": {"games": len(games), "wins": w, "losses": l, "draws": d, "by_mode": dict(by_mode),
                   "flags": len(flags), "lessons_passed": sum(1 for x in lessons if x.passed),
                   "lessons_total": len(CATALOG), "achievements": len(ach), "achievements_total": len(ACHIEVEMENTS)},
        "achievements": [{"key": k, "unlocked": k in ach, "ts": iso(ach[k].ts) if k in ach else None} | v
                         for k, v in ACHIEVEMENTS.items()],
        "topics": await topic_stats(db, user.id, games),
        "graph": graph[-40:],
        "history": list(reversed(history))[:30],
    }
