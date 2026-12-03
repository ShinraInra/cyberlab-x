"""AI Security Assistant (Russian).

A local, deterministic expert module - NOT a large language model and it never
calls external services (the backend has no internet egress by design).
It answers only from real lab data: the running/finished round state, IDS
alerts, raw telemetry and findings. When data is missing it says so.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from sqlalchemy import desc, select

from ..lab.detection import RULES
from ..lab.engine import engine
from ..lab.scenarios import CATALOG
from ..models import Alert, Event, LabLog, Round, User
from .kb import RULE_KB, RULE_TITLES_RU, SEV_RU, VULN_KB

DISCLAIMER = "Локальный экспертный модуль CYBERLAB X: отвечает только по данным лаборатории, без внешней нейросети."


def _visible_vulns(role: str, state: dict, finished: bool) -> list[str]:
    out = []
    for k, v in state.get("vulns", {}).items():
        if finished or role == "admin" or (role == "blue" and v["blue_found"]) or (role == "red" and v["captured"]):
            out.append(k)
    return out


def explain_vuln(key: str) -> dict:
    kb, spec = VULN_KB[key], CATALOG[key]
    return {"key": key, "title": kb["name"], "node": spec["node"], "severity": SEV_RU[spec["severity"]],
            "what": kb["what"], "risk": kb["risk"], "detect": kb["detect"], "fix": kb["fix"], "harden": kb["harden"]}


async def _round_state(db, round_id: int | None) -> tuple[Round | None, dict, bool]:
    if round_id is None or round_id == engine.state.get("round_id"):
        rid = engine.state.get("round_id")
        return (await db.get(Round, rid) if rid else None), engine.state, False
    rnd = await db.get(Round, round_id)
    return rnd, (rnd.state or {}) if rnd else {}, bool(rnd and rnd.status == "finished")


async def vulnerabilities(db, user: User, round_id: int | None) -> dict:
    rnd, state, finished = await _round_state(db, round_id)
    if not rnd:
        return {"answer": "Сейчас нет активного раунда, и раунд не выбран — анализировать нечего. Запустите игру "
                          "на странице Battle Arena.", "items": [], "enough_data": False}
    keys = _visible_vulns(user.role, state, finished)
    if not keys:
        msg = ("Вы ещё не подтвердили ни одной уязвимости в этом раунде. Сначала проведите разведку и сканирование."
               if user.role == "red" else
               "Ни одна проблема ещё не выявлена. Проведите аудит хостов или разберите алерты IDS — тогда я смогу "
               "объяснить, что найдено.")
        return {"answer": msg, "items": [], "enough_data": False}
    items = []
    for k in keys:
        v = state["vulns"][k]
        e = explain_vuln(k)
        e["status"] = ("исправлено" if v["remediated"] else "эксплуатирована" if v["captured"] else "открыта")
        items.append(e)
    return {"answer": f"Раунд #{rnd.id}: вам видно уязвимостей — {len(items)}. Ниже объяснение каждой и безопасный "
                      "способ исправления.", "items": items, "enough_data": True}


async def analyze_logs(db, user: User, round_id: int | None, minutes: int = 15) -> dict:
    rnd, state, finished = await _round_state(db, round_id)
    rid = rnd.id if rnd else None
    if user.role in ("blue", "admin") or finished:
        q = select(LabLog).order_by(desc(LabLog.id)).limit(2000)
        q = q.where(LabLog.round_id == rid) if rid else q
        logs = (await db.execute(q)).scalars().all()
        aq = select(Alert).order_by(desc(Alert.id)).limit(500)
        aq = aq.where(Alert.round_id == rid) if rid else aq
        alerts = (await db.execute(aq)).scalars().all()
    else:
        # Red sees only what Red is allowed to see: its own actions and IDS hits it triggered
        ev = (await db.execute(select(Event).where(Event.round_id == rid, Event.visibility.in_(["all", "red"]))
                               .order_by(desc(Event.id)).limit(300))).scalars().all() if rid else []
        if not ev:
            return {"answer": "Недостаточно данных: в этом раунде ваших действий ещё не было.", "sections": [],
                    "enough_data": False}
        kinds = Counter(e.kind for e in ev)
        ids = [e for e in ev if e.kind == "ids_alert"]
        sections = [{"title": "Ваша активность", "lines": [f"{k}: {n}" for k, n in kinds.most_common()]}]
        if ids:
            rules = Counter((e.data or {}).get("rule", "?") for e in ids)
            sections.append({"title": "Вас заметила система обнаружения", "lines": [
                f"{RULE_TITLES_RU.get(r, r)} — {n} раз(а). {RULE_KB.get(r, '')}" for r, n in rules.most_common()]})
            sections.append({"title": "Совет", "lines": [
                "Действуйте точнее: меньше перебора и сканирования всех портов подряд — это и вызывает тревоги.",
                "Не трогайте hp-01: это ловушка, любое касание сразу даёт защитникам очки."]})
        else:
            sections.append({"title": "Скрытность", "lines": ["Пока ни одно ваше действие не вызвало тревогу IDS."]})
        return {"answer": f"Проанализировано событий: {len(ev)}.", "sections": sections, "enough_data": True}

    if not logs and not alerts:
        return {"answer": "Недостаточно данных: в журналах этого раунда пока нет событий. Подождите активности "
                          "атакующего или проверьте, что узлы онлайн.", "sections": [], "enough_data": False}
    sections = []
    by_type = Counter(l.type for l in logs)
    by_node = Counter(l.node for l in logs)
    by_src = Counter(l.src for l in logs if l.src)
    sections.append({"title": "Что в журналах", "lines": [
        f"Всего записей телеметрии: {len(logs)}; алертов IDS: {len(alerts)}.",
        "Чаще всего: " + ", ".join(f"{t} ({n})" for t, n in by_type.most_common(5)),
        "Самые активные хосты: " + ", ".join(f"{n} ({c})" for n, c in by_node.most_common(4)),
        *(["Главный источник активности: " + ", ".join(f"{s} ({c})" for s, c in by_src.most_common(3))] if by_src else []),
    ]})
    if alerts:
        rules = Counter(a.rule for a in alerts)
        sections.append({"title": "Подозрительная активность", "lines": [
            f"{RULE_TITLES_RU.get(r, r)} ×{n}: {RULE_KB.get(r, '')}" for r, n in rules.most_common()]})
        new = [a for a in alerts if a.status == "new"]
        if new:
            worst = sorted(new, key=lambda a: ["critical", "high", "medium", "low", "info"].index(a.severity))[:3]
            sections.append({"title": "Что сделать сейчас", "lines": [
                f"Не разобрано алертов: {len(new)}. Начните с самых опасных:",
                *[f"#{a.id} [{SEV_RU.get(a.severity, a.severity)}] {a.title} на {a.node}" for a in worst],
                "Разбор алерта (Ack) часто раскрывает, какая уязвимость атакуется, — после этого её можно исправить."]})
    else:
        sections.append({"title": "Подозрительная активность", "lines": ["Алертов нет. Проверьте, что правила "
                         "обнаружения включены: без них атаки на веб-приложение не видны."]})
    rules_state = state.get("rules", {})
    off = [r for r, spec in RULES.items() if not rules_state.get(r, spec["default"]) and not spec.get("locked")]
    if off and not finished:
        sections.append({"title": "Слепые зоны", "lines": [
            "Выключены правила: " + ", ".join(RULE_TITLES_RU.get(r, r) for r in off) + ". Атаки этих типов не будут "
            "замечены."]})
    return {"answer": f"Анализ {'завершённого ' if finished else ''}раунда #{rid}.", "sections": sections,
            "enough_data": True}


async def hardening(db, user: User, round_id: int | None) -> dict:
    rnd, state, finished = await _round_state(db, round_id)
    if not rnd:
        return {"answer": "Нет данных раунда. Запустите игру, и я дам рекомендации по реальному состоянию серверов.",
                "items": [], "enough_data": False}
    lines = []
    keys = _visible_vulns(user.role, state, finished)
    for k in keys:
        v = state["vulns"][k]
        if not v["remediated"]:
            lines.append(f"[{SEV_RU[CATALOG[k]['severity']]}] {VULN_KB[k]['name']} ({CATALOG[k]['node']}): "
                         + VULN_KB[k]["fix"][0])
    if user.role in ("blue", "admin") or finished:
        if not state.get("waf"):
            lines.append("WAF выключен: включите его перед web-01 как дополнительный барьер (не вместо исправления кода).")
        rules_state = state.get("rules", {})
        off = [r for r, spec in RULES.items() if not rules_state.get(r, spec["default"]) and not spec.get("locked")]
        if off:
            lines.append("Включите правила обнаружения: " + ", ".join(RULE_TITLES_RU.get(r, r) for r in off) + ".")
        if not state.get("firewall"):
            lines.append("Нет ни одного правила файрвола: сегментируйте доступ к базе данных и тестовым сервисам.")
    if not lines:
        lines.append("По известным данным открытых проблем нет. Продолжайте мониторинг и регулярные аудиты.")
    return {"answer": "Рекомендации по усилению защиты (по реальному состоянию раунда):", "items": lines,
            "enough_data": True}


async def explain_alert(db, user: User, alert_id: int) -> dict:
    if user.role not in ("blue", "admin"):
        return {"answer": "Разбор алертов доступен команде Blue.", "enough_data": False}
    a = await db.get(Alert, alert_id)
    if not a:
        return {"answer": f"Алерт #{alert_id} не найден.", "enough_data": False}
    d = a.details or {}
    lines = [f"Правило: {RULE_TITLES_RU.get(a.rule, a.rule)} (важность: {SEV_RU.get(a.severity, a.severity)}).",
             RULE_KB.get(a.rule, ""), f"Хост: {a.node}. Повторов: {d.get('count', 1)}."]
    for k in ("path", "ports", "user", "service", "src", "status"):
        if k in d:
            lines.append(f"{k}: {d[k]}")
    lines.append("Что делать: разберите алерт (Ack), чтобы понять затронутую уязвимость; при повторяющейся атаке "
                 "используйте блокировку источника; затем исправьте первопричину.")
    return {"answer": f"Алерт #{a.id}: {a.title}", "items": lines, "enough_data": True}


INTENTS = [
    (("лог", "журнал", "телеметр", "подозр", "активн", "алерт", "тревог", "атак"), "logs"),
    (("исправ", "почин", "закры", "усил", "рекоменд", "защит", "hardening"), "hardening"),
    (("уязвим", "объясн", "что такое", "sql", "xss", "idor", "env", "бэкап", "ftp", "ssh", "парол"), "vulns"),
]


async def ask(db, user: User, question: str, round_id: int | None) -> dict:
    q = question.lower().strip()
    intent = next((name for words, name in INTENTS if any(w in q for w in words)), None)
    if intent == "logs":
        res = await analyze_logs(db, user, round_id)
    elif intent == "hardening":
        res = await hardening(db, user, round_id)
    elif intent == "vulns":
        res = await vulnerabilities(db, user, round_id)
        # narrow to a specific vulnerability if the question names one
        names = {"sql": "web-sqli", "xss": "web-xss", "idor": "web-idor", ".env": "web-env", "env": "web-env",
                 "бэкап": "web-backup", "ftp": "test-ftp-anon", "ssh": "web-ssh-old", "парол": "db-weak-auth",
                 "0777": "test-perms", "права": "test-perms"}
        hit = next((k for w, k in names.items() if w in q), None)
        if hit and res.get("items"):
            res["items"] = [i for i in res["items"] if i["key"] == hit] or res["items"]
        elif hit and not res.get("items"):
            res["answer"] += " Общая справка по теме ниже — в вашем раунде эта проблема не подтверждена."
            res["items"] = [explain_vuln(hit) | {"status": "справка"}]
    else:
        return {"answer": "Я помогаю по данным лаборатории. Спросите, например: «проанализируй журналы», "
                          "«объясни найденные уязвимости», «как усилить защиту?», «что такое SQL-инъекция?».",
                "enough_data": False, "disclaimer": DISCLAIMER}
    res["disclaimer"] = DISCLAIMER
    res["intent"] = intent
    return res


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
