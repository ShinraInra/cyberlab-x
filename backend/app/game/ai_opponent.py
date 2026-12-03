"""AI Game Engine: a real opponent that plays Red or Blue inside the isolated lab.

The AI never touches the OS or any network directly. It can only call a fixed
whitelist of game functions on the LabEngine (the same functions human players
use through the API): discovery, scans, HTTP requests via the fw-01 gateway,
credential tests, finding submission, alert triage, audits, remediation,
detection rules, WAF and containment. Every decision is persisted
(AIDecision) and drives real lab telemetry, so the human opponent sees the AI
through the normal IDS / scoring pipeline.
"""
from __future__ import annotations

import asyncio
import logging
import random
import re
import time

import httpx
from sqlalchemy import case, desc, func, select

from ..db import SessionLocal
from ..hub import hub
from ..lab.engine import ActionError, GatewayBlocked, engine
from ..lab.scenarios import CATALOG, is_open
from ..models import AIDecision, Alert, User
from .kb import VULN_KB

log = logging.getLogger("cyberlab.ai")
FLAG_RE = re.compile(r"CLX\{[0-9a-f]{16}\}")

LEVELS: dict[str, dict] = {
    "beginner": dict(label="Новичок", delay=(15, 22), parallel=1, mistake=0.35, adapt=False, memory=False,
                     hints=True, attention=0.55),
    "intermediate": dict(label="Средний", delay=(9, 13), parallel=2, mistake=0.15, adapt=False, memory=True,
                         hints=False, attention=0.8),
    "advanced": dict(label="Продвинутый", delay=(6, 9), parallel=2, mistake=0.06, adapt=True, memory=True,
                     hints=False, attention=0.95),
    "expert": dict(label="Эксперт", delay=(4, 6), parallel=3, mistake=0.0, adapt=True, memory=True,
                   hints=False, attention=1.0),
}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Red action catalogue: id -> (base priority, human readable goal)
RED_ACTIONS = {
    "exploit:env": (10, "скачать опубликованный .env"),
    "exploit:idor": (9, "прочитать профиль администратора через IDOR"),
    "exploit:db": (9, "войти в БД с паролем по умолчанию"),
    "exploit:perms": (8, "прочитать конфиг с правами 0777"),
    "exploit:sqli": (8, "извлечь секреты через SQL-инъекцию"),
    "exploit:backup": (7, "найти бэкап через robots.txt"),
    "exploit:ftp": (7, "войти на FTP анонимно"),
    "exploit:xss": (6, "подтвердить XSS на /greet"),
    "exploit:dbexposed": (5, "зафиксировать открытый порт БД"),
    "exploit:ssh": (5, "зафиксировать устаревший SSH"),
}
RED_NODE = {"exploit:env": "web-01", "exploit:idor": "web-01", "exploit:sqli": "web-01", "exploit:backup": "web-01",
            "exploit:xss": "web-01", "exploit:ssh": "web-01", "exploit:db": "db-01", "exploit:dbexposed": "db-01",
            "exploit:ftp": "test-01", "exploit:perms": "test-01"}
WEB_PAYLOAD_ACTIONS = {"exploit:sqli", "exploit:xss"}


class AIOpponent:
    def __init__(self, session_id: str, round_id: int, side: str, level: str, user_id: int, human_team: str) -> None:
        self.session_id, self.round_id, self.side, self.level = session_id, round_id, side, level
        self.cfg = LEVELS[level]
        self.user_id, self.human_team = user_id, human_team
        self.user: User | None = None
        self.rng = random.Random()
        self.task: asyncio.Task | None = None
        self.tick = 0
        self.decisions = 0
        self.phase = "подготовка"
        self.memory: dict[str, float] = {}
        self.node_memory: dict[str, int] = {}
        # red belief state (what the AI has learned by itself)
        self.hosts: list[str] = []
        self.scans: dict[str, list[dict]] = {}
        self.done: set[str] = set()
        self.attempts: dict[str, int] = {}
        self.retry_at: dict[str, float] = {}
        self.blocked_until = 0.0
        self.waf_seen = False
        # blue belief state
        self.seen_alerts: set[int] = set()
        self.audit_rr = 0

    # ------------------------------------------------------------------ lifecycle
    def _save_belief(self) -> None:
        ai = engine.state.get("ai")
        if isinstance(ai, dict) and engine.state.get("round_id") == self.round_id:
            ai["belief"] = {"hosts": self.hosts, "scans": self.scans, "done": sorted(self.done),
                            "attempts": self.attempts, "waf_seen": self.waf_seen, "seen_alerts": sorted(self.seen_alerts),
                            "audit_rr": self.audit_rr, "decisions": self.decisions, "tick": self.tick}

    def _restore_belief(self) -> None:
        b = (engine.state.get("ai") or {}).get("belief") or {}
        self.hosts, self.scans = b.get("hosts", []), b.get("scans", {})
        self.done, self.attempts = set(b.get("done", [])), b.get("attempts", {})
        self.waf_seen, self.seen_alerts = b.get("waf_seen", False), set(b.get("seen_alerts", []))
        self.audit_rr, self.decisions, self.tick = b.get("audit_rr", 0), b.get("decisions", 0), b.get("tick", 0)

    async def start(self) -> None:
        self._restore_belief()  # resume after a server restart without forgetting what was learned
        async with SessionLocal() as db:
            self.user = await db.get(User, self.user_id)
        if self.cfg["memory"]:
            await self._load_memory()
        self.task = asyncio.create_task(self._loop())

    def stop(self) -> None:
        if self.task:
            self.task.cancel()

    def alive(self) -> bool:
        return engine.state.get("round_id") == self.round_id

    async def _loop(self) -> None:
        await asyncio.sleep(3)
        await self._status("старт")
        while self.alive():
            try:
                self.tick += 1
                plans = await (self._plan_red() if self.side == "red" else self._plan_blue())
                plans = plans[: self.cfg["parallel"]]
                if plans:
                    await asyncio.gather(*(self._execute(p) for p in plans))
                if self.cfg["hints"] and self.tick % 3 == 0:
                    await self._hint()
                await self._status(self.phase)
                self._save_belief()
                await engine.save_state()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("AI tick failed")
            lo, hi = self.cfg["delay"]
            await asyncio.sleep(self.rng.uniform(lo, hi))

    async def _load_memory(self) -> None:
        """Strategy between rounds: success rate of each action family in previous games of this side."""
        async with SessionLocal() as db:
            rows = (await db.execute(
                select(AIDecision.action, func.count(AIDecision.id), func.sum(case((AIDecision.success.is_(True), 1), else_=0)))
                .where(AIDecision.side == self.side, AIDecision.session_id != self.session_id)
                .group_by(AIDecision.action))).all()
            for action, n, ok in rows:
                if n:
                    self.memory[action] = (ok or 0) / n
            if self.side == "blue":
                # which nodes did the attacker exploit most in earlier rounds? audit them first
                from ..models import Finding
                for node, n in (await db.execute(select(Finding.node, func.count(Finding.id))
                                                 .where(Finding.status == "accepted").group_by(Finding.node))).all():
                    self.node_memory[node] = n

    # ------------------------------------------------------------------ bookkeeping
    async def _record(self, action: str, target: str, reasoning: str, outcome: str, success: bool,
                      mistake: bool = False) -> None:
        self.decisions += 1
        async with SessionLocal() as db:
            db.add(AIDecision(session_id=self.session_id, round_id=self.round_id, side=self.side, level=self.level,
                              action=action[:40], target=target[:60], reasoning=reasoning[:400],
                              outcome=outcome[:400], success=success, mistake=mistake))
            await db.commit()
        await hub.broadcast({"type": "ai_decision", "side": self.side, "count": self.decisions})

    async def _status(self, phase: str) -> None:
        self.phase = phase
        await hub.broadcast({"type": "ai_status", "side": self.side, "level": self.level, "phase": phase,
                             "decisions": self.decisions, "round_id": self.round_id})

    async def _hint(self) -> None:
        """Beginner level: the AI coaches the human (the hint text comes from the KB, the target from real state)."""
        vulns = engine.state.get("vulns", {})
        if self.human_team == "red":
            open_keys = [k for k, v in vulns.items() if not v["captured"] and is_open(engine.state, k)]
            text = VULN_KB[self.rng.choice(open_keys)]["red_hint"] if open_keys else None
        else:
            hidden = [k for k, v in vulns.items() if not v["blue_found"] and not v["remediated"]]
            text = VULN_KB[self.rng.choice(hidden)]["blue_hint"] if hidden else None
        if text:
            await engine.emit("system", "ai_hint", f"Подсказка ИИ-тренера: {text}", visibility=self.human_team)

    async def _execute(self, plan: tuple) -> None:
        action, target, reasoning, fn, mistake = plan
        try:
            ok, outcome = await fn()
        except GatewayBlocked as exc:
            ok, outcome = False, f"заблокировано защитой: {exc}"
            if "blocked" in str(exc).lower() or "contain" in str(exc).lower() or "drop" in str(exc).lower():
                self.blocked_until = time.time() + 45
        except ActionError as exc:
            ok, outcome = False, f"отказ: {exc}"
        except (OSError, asyncio.TimeoutError, httpx.HTTPError) as exc:
            ok, outcome = False, f"ошибка соединения: {type(exc).__name__}"
        await self._record(action, target, reasoning, outcome, ok, mistake)

    # ================================================================== RED brain
    def _red_ready(self, a: str) -> bool:
        if a in self.done or self.retry_at.get(a, 0) > time.time():
            return False
        node = RED_NODE[a]
        if node not in self.scans:
            return False
        ports = {p["port"]: p for p in self.scans[node] if p["state"] == "open"}
        need = {"exploit:ftp": 21, "exploit:perms": 8080, "exploit:db": 5432, "exploit:dbexposed": 5432,
                "exploit:ssh": 22}.get(a, 80)
        if need not in ports:
            return False
        if a == "exploit:ssh":
            return "7.2p2" in (ports[22].get("banner") or "")
        return True

    def _red_priority(self, a: str) -> float:
        base = RED_ACTIONS[a][0]
        if self.cfg["memory"] and a in self.memory:
            base += 6 * self.memory[a]
        if self.cfg["adapt"] and self.waf_seen and a in WEB_PAYLOAD_ACTIONS:
            base -= 8  # WAF in front of web-01: payload attacks are likely to fail, go elsewhere
        if not self.cfg["adapt"]:
            base += self.rng.uniform(-4, 4)  # weaker levels have a noisy, less optimal plan
        return base - 1.5 * self.attempts.get(a, 0)

    async def _plan_red(self) -> list[tuple]:
        if self.blocked_until > time.time():
            self.phase = "ожидание: атакующий заблокирован"
            if self.cfg["adapt"]:
                return []  # smart attacker waits out the containment instead of generating noise
        plans: list[tuple] = []
        mistake = self.rng.random() < self.cfg["mistake"]
        if not self.hosts:
            self.phase = "разведка сети"
            return [("discover", "10.66.0.0/24", "Сначала нужно узнать, какие хосты живы в сети лаборатории.",
                     self._a_discover, False)]
        targets = ["web-01", "db-01", "test-01"]
        if mistake and "hp-01" not in self.scans:
            plans.append(("scan", "hp-01", "Хост hp-01 выглядит интересно (на самом деле это ловушка).",
                          lambda: self._a_scan("hp-01"), True))
        unscanned = [t for t in targets if t not in self.scans]
        if self.cfg["adapt"]:
            unscanned.sort(key=lambda t: -sum(1 for a, n in RED_NODE.items() if n == t))
        for t in unscanned:
            plans.append(("scan", t, f"Инвентаризация сервисов {t}: без версий и портов атаковать вслепую.",
                          lambda t=t: self._a_scan(t), False))
        ready = sorted((a for a in RED_ACTIONS if self._red_ready(a)), key=self._red_priority, reverse=True)
        for a in ready:
            plans.append((a, RED_NODE[a], f"Цель: {RED_ACTIONS[a][1]} (приоритет {self._red_priority(a):.1f}).",
                          lambda a=a: self._red_exploit(a, mistake), mistake and a == "exploit:db"))
        if mistake and self.rng.random() < 0.5 and ready:
            plans.insert(0, ("submit", "test-01", "Отправляю находку без доказательства (ошибка новичка).",
                             self._a_bad_submit, True))
        self.phase = "атака" if ready else "сканирование" if unscanned else "поиск новых векторов"
        if not plans and self.tick % 4 == 0:
            # nothing obviously exploitable: re-scan to notice changes made by the defender
            t = self.rng.choice(targets)
            plans.append(("scan", t, "Новых векторов нет — пересканирую, вдруг защита что-то поменяла.",
                          lambda: self._a_scan(t), False))
        return plans

    async def _a_discover(self):
        hosts = await engine.red_discover(self.user)
        self.hosts = [h.get("id") or h.get("node") for h in hosts if isinstance(h, dict)]
        return True, f"найдено живых хостов: {len(hosts)}"

    async def _a_scan(self, node: str):
        res = await engine.red_scan(self.user, node, False)
        self.scans[node] = res.get("ports", [])
        opened = [f"{p['port']}" for p in self.scans[node] if p["state"] == "open"]
        return True, f"{node}: открытые порты {', '.join(opened) or 'нет'}"

    async def _a_bad_submit(self):
        r = await engine.submit_finding(self.user, "test-01", "sqli", "думаю, тут есть sql injection")
        return r["status"] == "accepted", f"находка: {r['status']} — {r['message']}"

    async def _submit(self, node: str, category: str, evidence: str) -> tuple[bool, str]:
        r = await engine.submit_finding(self.user, node, category, evidence)
        return r["status"] == "accepted", f"находка {r['status']} (+{r['points']}): {r['message']}"

    async def _get(self, node: str, port: int, path: str, params: dict | None = None) -> dict:
        res = await engine.red_web(self.user, node, port, path, params or {})
        if res.get("waf_blocked"):
            self.waf_seen = True
        return res

    async def _red_exploit(self, a: str, mistake: bool) -> tuple[bool, str]:
        self.attempts[a] = self.attempts.get(a, 0) + 1
        give_up = self.attempts[a] >= (2 if self.cfg["adapt"] else 4)

        def later(sec: float, text: str):
            self.retry_at[a] = time.time() + sec
            if give_up:
                self.done.add(a)
            return False, text

        def flag_of(body: str) -> str | None:
            m = FLAG_RE.search(body or "")
            return m.group(0) if m else None

        if a == "exploit:env":
            r = await self._get("web-01", 80, "/.env")
            f = flag_of(r.get("body", ""))
            if f:
                self.done.add(a)
                return await self._submit("web-01", "secret-leak", r["body"][:600])
            self.done.add(a)
            return False, f"/.env недоступен (HTTP {r['status']})"
        if a == "exploit:backup":
            r = await self._get("web-01", 80, "/robots.txt")
            if "/backup" not in r.get("body", ""):
                self.done.add(a)
                return False, "в robots.txt нет подсказок"
            r = await self._get("web-01", 80, "/backup/config.bak")
            f = flag_of(r.get("body", ""))
            self.done.add(a)
            if f:
                return await self._submit("web-01", "secret-leak", r["body"][:600])
            return False, f"бэкап недоступен (HTTP {r['status']})"
        if a == "exploit:idor":
            r = await self._get("web-01", 80, "/api/profile/1")
            f = flag_of(r.get("body", ""))
            self.done.add(a)
            if f:
                return await self._submit("web-01", "authz", r["body"][:600])
            return False, f"чужой профиль не отдаётся (HTTP {r['status']})"
        if a == "exploit:sqli":
            r = await self._get("web-01", 80, "/search", {"q": "zz' UNION SELECT id,name,value FROM secrets --"})
            if r.get("waf_blocked"):
                return later(40, "SQL-инъекцию заблокировал WAF")
            f = flag_of(r.get("body", ""))
            if f:
                self.done.add(a)
                return await self._submit("web-01", "sqli", r["body"][:900])
            self.done.add(a)
            return False, f"инъекция не сработала (HTTP {r['status']}) — похоже, запросы параметризованы"
        if a == "exploit:xss":
            r = await self._get("web-01", 80, "/greet", {"name": "<script>alert(1)</script>"})
            if r.get("waf_blocked"):
                return later(40, "XSS-нагрузку заблокировал WAF")
            self.done.add(a)
            if r.get("note"):
                return await self._submit("web-01", "xss", "payload <script>alert(1)</script> reflected unencoded on /greet")
            return False, "вывод экранируется — XSS нет"
        if a == "exploit:db":
            if mistake:
                for pw in ("admin", "123456", "root"):
                    await engine.red_service_login(self.user, "db-01", "db", "postgres", pw)
            r = await engine.red_service_login(self.user, "db-01", "db", "postgres", "postgres")
            self.done.add(a)
            f = flag_of(r.get("transcript", ""))
            if r["success"] and f:
                return await self._submit("db-01", "weak-auth", r["transcript"][:600])
            return False, "пароль по умолчанию не подошёл"
        if a == "exploit:dbexposed":
            self.done.add(a)
            return await self._submit("db-01", "exposure", "db-01:5432 reachable from operator network (service scan)")
        if a == "exploit:ssh":
            self.done.add(a)
            return await self._submit("web-01", "outdated", "web-01:22 banner SSH-2.0-OpenSSH_7.2p2 (outdated)")
        if a == "exploit:ftp":
            r = await engine.red_service_login(self.user, "test-01", "ftp", "anonymous", "guest@lab")
            self.done.add(a)
            if r["success"]:
                return await self._submit("test-01", "outdated", "vsFTPd 2.3.4 accepts anonymous login: " + r["transcript"][:300])
            return False, "анонимный вход запрещён"
        if a == "exploit:perms":
            r = await self._get("test-01", 8080, "/files/config.yml")
            f = flag_of(r.get("body", ""))
            self.done.add(a)
            if f:
                return await self._submit("test-01", "permissions", r["body"][:600])
            return False, f"конфиг закрыт (HTTP {r['status']})"
        return False, "неизвестное действие"

    # ================================================================== BLUE brain
    async def _plan_blue(self) -> list[tuple]:
        st = engine.state
        plans: list[tuple] = []
        mistake = self.rng.random() < self.cfg["mistake"]
        rules = st.get("rules", {})
        from ..lab.detection import RULES
        disabled = [r for r, spec in RULES.items() if not rules.get(r, spec["default"]) and not spec.get("locked")]
        if disabled:
            pick = disabled if self.cfg["parallel"] > 1 else disabled[:1]
            plans.append(("rules", ",".join(pick), "Включаю правила обнаружения: без них атаки не видны.",
                          lambda p=pick: self._b_rules(p), False))
        async with SessionLocal() as db:
            alerts = (await db.execute(select(Alert).where(Alert.round_id == self.round_id, Alert.status == "new")
                                       .order_by(desc(Alert.id)).limit(30))).scalars().all()
        noticed = [a for a in alerts if self.rng.random() < self.cfg["attention"]]
        if self.cfg["adapt"]:
            noticed.sort(key=lambda a: SEV_ORDER.get(a.severity, 5))
        else:
            self.rng.shuffle(noticed)
        # containment on fresh severe alerts (advanced+)
        if self.cfg["adapt"] and st.get("block_cooldown_until", 0) < time.time():
            severe = [a for a in noticed if a.severity in ("critical", "high") and a.rule != "port_scan"]
            if severe:
                al = severe[0]
                plans.append(("contain", f"alert#{al.id}", f"Свежая атака «{al.title}» — блокирую источник на 45 с.",
                              lambda al=al: self._b_block(al.id), False))
        for al in noticed[: 2 if self.cfg["parallel"] > 1 else 1]:
            plans.append(("triage", f"alert#{al.id}", f"Разбираю алерт {al.severity}: {al.title}.",
                          lambda al=al: self._b_ack(al.id), False))
        vulns = st.get("vulns", {})
        found = [k for k, v in vulns.items() if v["blue_found"] and not v["remediated"]]
        found.sort(key=lambda k: SEV_ORDER[CATALOG[k]["severity"]])
        if mistake and not found:
            hidden = [k for k, v in vulns.items() if not v["blue_found"]]
            if hidden:
                k = self.rng.choice(hidden)
                plans.append(("remediate", CATALOG[k]["node"], "Пробую исправить наугад, не проведя расследование "
                              "(ошибка новичка).", lambda k=k: self._b_fix(k), True))
        for k in found[:2]:
            plans.append(("remediate", CATALOG[k]["node"], f"Закрываю найденную проблему: {VULN_KB[k]['name']}.",
                          lambda k=k: self._b_fix(k), False))
        if not st.get("waf") and self.level != "beginner":
            web_hits = any(a.rule in ("sqli_signature", "xss_signature") for a in alerts) or \
                any(k in found for k in ("web-sqli", "web-xss"))
            if web_hits or self.level == "expert":
                plans.append(("waf", "web-01", "Есть признаки атак на веб-приложение — включаю WAF как временную меру.",
                              self._b_waf, False))
        # audits: nodes with alerts first (adaptive), memory of previous rounds (expert), else round robin
        nodes = ["web-01", "db-01", "test-01", "hp-01"]
        cooldown = st.get("audit_cooldown", {})
        free = [n for n in nodes if cooldown.get(n, 0) < time.time()]
        if free:
            if self.cfg["adapt"]:
                hot = {a.node for a in alerts}
                free.sort(key=lambda n: (n not in hot, -self.node_memory.get(n, 0)))
                n = free[0]
            else:
                n = free[self.audit_rr % len(free)]
                self.audit_rr += 1
            plans.append(("audit", n, f"Аудит хоста {n}: ищу неизвестные слабые места.", lambda n=n: self._b_audit(n),
                          mistake and n == "hp-01"))
        order = {"contain": 0, "rules": 1, "remediate": 2, "triage": 3, "waf": 4, "audit": 5}
        if self.cfg["adapt"]:
            plans.sort(key=lambda p: order[p[0]])
        else:
            self.rng.shuffle(plans)
        self.phase = "реагирование на инцидент" if noticed else "устранение уязвимостей" if found else "мониторинг и аудит"
        return plans

    async def _b_rules(self, rules: list[str]):
        for r in rules:
            await engine.set_rule(self.user, r, True)
        return True, f"включено правил: {len(rules)}"

    async def _b_ack(self, alert_id: int):
        r = await engine.ack_alert(self.user, alert_id)
        return True, f"алерт разобран (+{r['points']})"

    async def _b_block(self, alert_id: int):
        await engine.block_attacker(self.user, alert_id)
        return True, "источник атаки заблокирован на 45 с"

    async def _b_fix(self, key: str):
        r = await engine.remediate(self.user, CATALOG[key]["remediation"])
        return True, f"исправлено: {VULN_KB[key]['name']} (+{r['points']})"

    async def _b_waf(self):
        await engine.set_waf(self.user, True)
        return True, "WAF включён"

    async def _b_audit(self, node: str):
        r = await engine.audit_node(self.user, node)
        issue = r.get("new_issue")
        return bool(issue), f"найдено: {VULN_KB[issue['key']]['name']}" if issue else "новых проблем нет"


class AIController:
    """Owns the single AI opponent of the running round (one round at a time in the lab)."""

    def __init__(self) -> None:
        self.current: AIOpponent | None = None

    async def start_for_round(self) -> None:
        st = engine.state
        ai = st.get("ai")
        if not ai or not st.get("round_id"):
            return
        self.stop()
        self.current = AIOpponent(st.get("session_id") or "", st["round_id"], ai["side"], ai["level"], ai["user_id"],
                                  "blue" if ai["side"] == "red" else "red")
        await self.current.start()
        log.info("AI %s (%s) started for round #%s", ai["side"], ai["level"], st["round_id"])

    def stop(self) -> None:
        if self.current:
            self.current.stop()
            self.current = None

    async def on_round_end(self, round_id: int, result: dict) -> None:
        if self.current and self.current.round_id == round_id:
            self.stop()

    def status(self) -> dict | None:
        c = self.current
        if not c:
            return None
        return {"side": c.side, "level": c.level, "label": c.cfg["label"], "phase": c.phase, "decisions": c.decisions}


ai_controller = AIController()
