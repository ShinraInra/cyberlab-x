"""CYBERLAB X game & lab engine.

Owns the round state, pushes real configuration to lab nodes, receives node
telemetry (through the mon-01 collector), runs detection, scoring, missions
and broadcasts everything over WebSocket.
"""
from __future__ import annotations

import asyncio
import logging
import random
import secrets
import time
from datetime import datetime, timedelta, timezone

import httpx
from sqlalchemy import func, select, update

from labsvc.topology import (COLLECTOR_PORT, CONTROL_PORT, EMBEDDED_PORT_OFFSET, LINKS, NODES, embedded_host,
                             real_nodes)

from ..config import get_settings
from ..db import SessionLocal
from ..hub import hub
from ..models import (Alert, AppSetting, Event, Finding, Incident, LabLog, Mission, Round, RoundVuln, ScoreEntry,
                      User)
from . import missions as mission_mod
from .detection import RULE_REVEALS, RULES, Detector, summarize
from .gateway import GatewayBlocked, LabGateway
from .scenarios import (CATALOG, CRITICAL_SERVICES, DIFF_MULT, REMEDIATIONS, SERVICE_FIXES, SEV_POINTS,
                        build_node_configs, is_open, new_flag, pick_scenario)

log = logging.getLogger("cyberlab.engine")
settings = get_settings()
ACK_POINTS = {"critical": 30, "high": 20, "medium": 10, "low": 5, "info": 0}


class ActionError(Exception):
    """User-facing error for a refused lab action."""


DIFF_RU = {"easy": "лёгкая", "normal": "средняя", "hard": "сложная"}
FINDING_RU = {"accepted": "принята", "duplicate": "повтор", "rejected": "отклонена"}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


def default_state() -> dict:
    return {
        "round_id": None, "difficulty": None, "vulns": {}, "firewall": [], "fw_seq": 0, "waf": False,
        "rules": {k: v["default"] for k, v in RULES.items()}, "services_off": [], "attacker_blocked_until": 0,
        "block_cooldown_until": 0, "db_password": secrets.token_hex(16), "audit_cooldown": {}, "stats": {},
        "mode": None, "session_id": None, "ai": None,
    }


class LabEngine:
    def __init__(self) -> None:
        self.state: dict = default_state()
        self.gateway = LabGateway(lambda: self.state)
        self.gateway.sink = self.ingest_lab_events
        self.detector = Detector()
        self.lock = asyncio.Lock()
        self.node_health: dict[str, dict] = {}
        self.collector_health: dict = {}
        self.last_alert: dict[tuple, tuple[int, float]] = {}
        self.node_last_alert: dict[str, float] = {}
        self.tasks: list[asyncio.Task] = []
        self.runtimes: list = []
        self.last_push_ok: dict[str, bool] = {}
        self.honeypot_bonus_at = 0.0
        self.end_hooks: list = []  # async callables(round_id, result) run after a round ends

    # =================================================================== lifecycle
    async def startup(self) -> None:
        async with SessionLocal() as db:
            rnd = (await db.execute(select(Round).where(Round.status == "running").order_by(Round.id.desc()))).scalars().first()
            fog = await db.get(AppSetting, "fog_of_war")
            hub.fog_of_war = bool(fog.value.get("enabled", True)) if fog else True
            if rnd:
                self.state = {**default_state(), **(rnd.state or {})}
                log.info("resumed running round #%s", rnd.id)
        if settings.lab_mode == "embedded":
            await self._start_embedded_lab()
        self.tasks.append(asyncio.create_task(self._sync_loop()))
        self.tasks.append(asyncio.create_task(self._timer_loop()))

    async def shutdown(self) -> None:
        for t in self.tasks:
            t.cancel()

    async def _start_embedded_lab(self) -> None:
        from labsvc.node import run_collector, run_node

        token = settings.lab_control_token
        mon_host = embedded_host("mon-01")
        self.runtimes.append(await run_collector(mon_host, EMBEDDED_PORT_OFFSET, token, None, sink=self.ingest_lab_events))
        collector = f"http://{mon_host}:{COLLECTOR_PORT + EMBEDDED_PORT_OFFSET}/ingest"
        for nid in real_nodes():
            if nid == "mon-01":
                continue
            self.runtimes.append(await run_node(nid, embedded_host(nid), EMBEDDED_PORT_OFFSET, token, collector))
        await asyncio.sleep(0.5)
        log.info("embedded lab started on 127.66.0.0/24 (+%s port offset)", EMBEDDED_PORT_OFFSET)

    def control_url(self, node: str) -> str:
        if node == "mon-01":
            port = COLLECTOR_PORT
            path = "/health"
        else:
            port, path = CONTROL_PORT, "/__lab/health"
        if settings.lab_mode == "docker":
            return f"http://{NODES[node]['ip']}:{port}{path}"
        return f"http://{embedded_host(node)}:{port + EMBEDDED_PORT_OFFSET}{path}"

    async def push_configs(self) -> dict[str, bool]:
        cfgs = build_node_configs(self.state)
        results = {}
        async with httpx.AsyncClient(timeout=4) as client:
            async def push(node, cfg):
                url = self.control_url(node).replace("/__lab/health", "/__lab/config")
                try:
                    r = await client.put(url, json=cfg, headers={"X-Lab-Token": settings.lab_control_token})
                    results[node] = r.status_code == 200
                except httpx.HTTPError:
                    results[node] = False
            await asyncio.gather(*(push(n, c) for n, c in cfgs.items()))
        self.last_push_ok = results
        return results

    async def check_health(self) -> dict:
        async with httpx.AsyncClient(timeout=3) as client:
            async def probe(node):
                t0 = time.time()
                try:
                    r = await client.get(self.control_url(node))
                    data = r.json()
                    return node, {"online": r.status_code == 200, "latency_ms": round((time.time() - t0) * 1000, 1),
                                  "ports": data.get("ports", {}), "round": data.get("round"),
                                  "received": data.get("received"), "forwarded": data.get("forwarded")}
                except Exception as exc:
                    return node, {"online": False, "error": type(exc).__name__}
            res = await asyncio.gather(*(probe(n) for n in real_nodes()))
        self.node_health = dict(res)
        self.node_health["fw-01"] = {"online": True, "latency_ms": 0, "ports": {}, "role": "gateway"}
        return self.node_health

    async def _sync_loop(self) -> None:
        """Keep nodes configured (re-push after container restarts) and track health."""
        prev_online: dict[str, bool] = {}
        while True:
            try:
                health = await self.check_health()
                need_push = any(h.get("online") and (h.get("round") != self.state.get("round_id")
                                                    or not self.last_push_ok.get(n, False))
                                for n, h in health.items() if n not in ("fw-01", "mon-01"))
                if need_push:
                    await self.push_configs()
                changed = {n: h["online"] for n, h in health.items() if prev_online.get(n) != h["online"]}
                if changed and prev_online:
                    for n, online in changed.items():
                        await self.emit("system", "node_status", f"{n} {'в сети' if online else 'НЕ В СЕТИ'}",
                                        node=n, severity="info" if online else "high")
                prev_online = {n: h["online"] for n, h in health.items()}
                await hub.broadcast({"type": "health", "nodes": self.node_health})
            except Exception:
                log.exception("sync loop error")
            await asyncio.sleep(5)

    async def _timer_loop(self) -> None:
        while True:
            await asyncio.sleep(2)
            try:
                if self.state.get("round_id") and self.state.get("ends_at"):
                    if datetime.fromisoformat(self.state["ends_at"]) <= utcnow():
                        await self.end_round("время вышло")
            except Exception:
                log.exception("timer loop error")

    # =================================================================== events / persistence
    async def emit(self, team: str, kind: str, title: str, *, visibility: str = "all", node: str | None = None,
                   severity: str = "info", actor: User | None = None, data: dict | None = None) -> dict:
        async with SessionLocal() as db:
            ev = Event(round_id=self.state.get("round_id"), team=team, kind=kind, visibility=visibility,
                       actor_id=actor.id if actor else None, node=node, severity=severity, title=title[:200],
                       data=data or {})
            db.add(ev)
            await db.commit()
            payload = event_dict(ev, actor.display_name if actor else None)
        await hub.broadcast({"type": "event", "event": payload}, visibility)
        return payload

    async def save_state(self) -> None:
        rid = self.state.get("round_id")
        if not rid:
            return
        async with SessionLocal() as db:
            await db.execute(update(Round).where(Round.id == rid).values(state=self.state))
            await db.commit()

    async def state_changed(self, reason: str, node: str | None = None, push: bool = True) -> None:
        await self.save_state()
        if push:
            await self.push_configs()
        await hub.broadcast({"type": "state_changed", "reason": reason, "node": node})

    def _stat(self, key: str, inc: int = 1) -> None:
        st = self.state.setdefault("stats", {})
        st[key] = st.get(key, 0) + inc

    async def add_score(self, team: str, points: int, reason: str, user: User | None = None) -> None:
        rid = self.state.get("round_id")
        if not rid or points == 0:
            return
        async with SessionLocal() as db:
            db.add(ScoreEntry(round_id=rid, team=team, user_id=user.id if user else None, points=points, reason=reason))
            col = Round.red_score if team == "red" else Round.blue_score
            await db.execute(update(Round).where(Round.id == rid).values({col: col + points}))
            await db.commit()
            rnd = await db.get(Round, rid)
            scores = {"red": rnd.red_score, "blue": rnd.blue_score}
        await hub.broadcast({"type": "score", "scores": scores, "delta": {"team": team, "points": points,
                                                                          "reason": reason}})

    async def check_missions(self) -> None:
        rid = self.state.get("round_id")
        if not rid:
            return
        done = []
        async with SessionLocal() as db:
            ms = (await db.execute(select(Mission).where(Mission.round_id == rid, Mission.status == "open"))).scalars().all()
            for m in ms:
                res = mission_mod.check(m.key, self.state)
                if res:
                    m.status = res
                    m.completed_at = utcnow()
                    done.append((m.team, m.title, m.points, res))
            await db.commit()
        for team, title, pts, res in done:
            if res == "done":
                await self.add_score(team, pts, f"Mission complete: {title}")
            await self.emit(team, "mission", f"Миссия {'ВЫПОЛНЕНА' if res == 'done' else 'ПРОВАЛЕНА'}: {title}",
                            visibility=team, severity="info")
        if done:
            await hub.broadcast({"type": "missions_changed"})

    # =================================================================== rounds
    async def start_round(self, user: User, difficulty: str, minutes: int, *, mode: str = "cyber_war",
                          red_id: int | None = None, blue_id: int | None = None, session_id: str | None = None,
                          ai: dict | None = None, keys: list[str] | None = None) -> int:
        if difficulty not in DIFF_MULT:
            raise ActionError("сложность должна быть easy, normal или hard")
        minutes = max(5, min(int(minutes), 180))
        async with self.lock:
            if self.state.get("round_id"):
                raise ActionError("Игра уже идёт")
            rng = random.Random()
            keys = keys or pick_scenario(difficulty, rng)
            async with SessionLocal() as db:
                red = (await db.execute(select(User).where(User.role == "red", User.is_active.is_(True)))).scalars().all()
                blue = (await db.execute(select(User).where(User.role == "blue", User.is_active.is_(True)))).scalars().all()
                online = {p["user_id"] for p in hub.presence()}
                pick = lambda users: next((u.id for u in users if u.id in online), users[0].id if users else None)
                rnd = Round(difficulty=difficulty, ends_at=utcnow() + timedelta(minutes=minutes),
                            red_user_id=red_id if red_id is not None else (pick(red) if mode == "cyber_war" else None),
                            blue_user_id=blue_id if blue_id is not None else (pick(blue) if mode == "cyber_war" else None),
                            state={})
                db.add(rnd)
                await db.flush()
                state = default_state()
                state.update(round_id=rnd.id, difficulty=difficulty, ends_at=iso(rnd.ends_at),
                             started_at=iso(rnd.started_at or utcnow()), mode=mode, session_id=session_id, ai=ai)
                for key, v in CATALOG.items():
                    active = key in keys
                    rv = RoundVuln(round_id=rnd.id, key=key, node=v["node"], category=v["category"],
                                   severity=v["severity"], title=v["title"], active=active, flag=new_flag())
                    db.add(rv)
                    await db.flush()
                    if active:
                        state["vulns"][key] = {"id": rv.id, "active": True, "flag": rv.flag, "remediated": False,
                                               "captured": False, "observed": False, "blue_found": False}
                if mode in ("cyber_war", "pvai", "training"):
                    for m in mission_mod.generate(keys, rng):
                        db.add(Mission(round_id=rnd.id, **m))
                rnd.state = state
                await db.commit()
                rid = rnd.id
            self.state = state
            self.detector.reset()
            self.last_alert.clear()
        await self.push_configs()
        await self.emit("system", "round", f"Игра #{rid} началась ({DIFF_RU.get(difficulty, difficulty)}, {minutes} мин), запустил {user.display_name}",
                        severity="info", actor=user)
        await hub.broadcast({"type": "round", "action": "started", "round_id": rid})
        return rid

    async def end_round(self, reason: str, user: User | None = None) -> dict | None:
        async with self.lock:
            rid = self.state.get("round_id")
            if not rid:
                return None
            async with SessionLocal() as db:
                rnd = await db.get(Round, rid)
                rnd.status = "finished"
                rnd.ended_at = utcnow()
                rnd.winner = "red" if rnd.red_score > rnd.blue_score else "blue" if rnd.blue_score > rnd.red_score else "draw"
                rnd.state = self.state
                await db.commit()
                mode = self.state.get("mode") or "cyber_war"
                if mode in ("cyber_war", "pvai"):
                    await self._apply_progression(db, rnd, elo=mode == "cyber_war")
                from .reports import build_report

                rnd.report = await build_report(db, rnd, reason)
                await db.commit()
                winner = rnd.winner
            self.state = {**default_state(), "rules": self.state.get("rules", default_state()["rules"])}
        for hook in self.end_hooks:
            try:
                await hook(rid, {"winner": winner, "reason": reason})
            except Exception:
                log.exception("round end hook failed")
        await self.push_configs()
        await self.emit("system", "round", f"Игра #{rid} окончена ({reason}). Победитель: {'ничья' if winner == 'draw' else winner.upper()}",
                        severity="info", actor=user)
        await hub.broadcast({"type": "round", "action": "finished", "round_id": rid, "winner": winner})
        return {"round_id": rid, "winner": winner}

    async def _apply_progression(self, db, rnd: Round, elo: bool = True) -> None:
        red = await db.get(User, rnd.red_user_id) if rnd.red_user_id else None
        blue = await db.get(User, rnd.blue_user_id) if rnd.blue_user_id else None
        if red and blue and elo:
            exp_red = 1 / (1 + 10 ** ((blue.rating - red.rating) / 400))
            s_red = 1.0 if rnd.winner == "red" else 0.0 if rnd.winner == "blue" else 0.5
            delta = round(32 * (s_red - exp_red))
            red.rating += delta
            blue.rating -= delta
        for u, team, score in ((red, "red", rnd.red_score), (blue, "blue", rnd.blue_score)):
            if not u:
                continue
            if rnd.winner == team:
                u.wins += 1
                bonus = 150
            elif rnd.winner == "draw":
                u.draws += 1
                bonus = 75
            else:
                u.losses += 1
                bonus = 30
            u.xp += max(score, 0) // 2 + bonus
        await db.commit()

    async def maybe_finish(self) -> None:
        vulns = self.state.get("vulns", {})
        if vulns and all(v["captured"] or v["remediated"] for v in vulns.values()):
            await self.end_round("все уязвимости закрыты или взломаны")

    # =================================================================== telemetry ingest + detection
    async def ingest_lab_events(self, events: list[dict]) -> int:
        rid = self.state.get("round_id")
        logs, alerts_out = [], []
        async with SessionLocal() as db:
            for ev in events[:500]:
                node = ev.get("node") if ev.get("node") in NODES else "unknown"
                ts = datetime.fromtimestamp(float(ev.get("ts", time.time())), timezone.utc)
                row = LabLog(round_id=rid, ts=ts, node=node, type=str(ev.get("type", "?"))[:30],
                             port=ev.get("port"), src=str(ev.get("src", ""))[:64], summary=summarize(ev),
                             data={k: v for k, v in ev.items() if k not in ("node", "type", "src", "port", "ts")})
                db.add(row)
                logs.append(row)
                for a in self.detector.evaluate(ev, self.state.get("rules", {})):
                    key = (a["rule"], a["node"])
                    prev = self.last_alert.get(key)
                    if prev and time.time() - prev[1] < 30:
                        existing = await db.get(Alert, prev[0])
                        if existing:
                            existing.details = {**existing.details, "count": existing.details.get("count", 1) + 1}
                            self.last_alert[key] = (prev[0], time.time())
                            continue
                    al = Alert(round_id=rid, rule=a["rule"], severity=a["severity"], node=a["node"],
                               title=a["title"][:200], details={**a["details"], "count": 1})
                    db.add(al)
                    await db.flush()
                    self.last_alert[key] = (al.id, time.time())
                    alerts_out.append(al)
            await db.commit()
            log_payload = [lablog_dict(r) for r in logs]
            alert_payload = [alert_dict(a) for a in alerts_out]
        if log_payload:
            await hub.broadcast({"type": "lablogs", "logs": log_payload}, "blue")
        for a in alert_payload:
            self.node_last_alert[a["node"] or ""] = time.time()
            await hub.broadcast({"type": "alert", "alert": a}, "blue")
            await self.emit("lab", "ids_alert", f"IDS: {a['title']}", visibility="red", node=a["node"],
                            severity=a["severity"], data={"rule": a["rule"]})
            if a["rule"] == "port_scan" and rid and self.state["stats"].get("findings_ok", 0) == 0:
                self.state["stats"]["first_finding_after_scan_alert"] = True
            if a["rule"] == "honeypot_touch" and rid and time.time() - self.honeypot_bonus_at > 60:
                self.honeypot_bonus_at = time.time()
                await self.add_score("blue", 30, "Deception: attacker interacted with honeypot")
        return len(logs)

    # =================================================================== RED actions
    def _require_round_vuln(self, key: str) -> dict | None:
        return self.state.get("vulns", {}).get(key)

    def _observe(self, key: str) -> None:
        v = self.state.get("vulns", {}).get(key)
        if v and is_open(self.state, key) and not v.get("observed"):
            v["observed"] = True

    async def red_discover(self, user: User) -> list[dict]:
        hosts = await self.gateway.discover("red")
        self._stat("discover")
        await self.emit("red", "discovery", f"Обнаружение узлов: найдено {len(hosts)} в 10.66.0.0/24",
                        visibility="red", actor=user, data={"hosts": hosts})
        await self.save_state()
        await self.check_missions()
        return hosts

    async def red_scan(self, user: User, node: str, use_nmap: bool) -> dict:
        result = await self.gateway.scan(node, None, "red", use_nmap)
        scanned = set(self.state.setdefault("stats", {}).get("scanned_nodes", []))
        scanned.add(node)
        self.state["stats"]["scanned_nodes"] = sorted(scanned)
        for p in result.get("ports", []):
            b = p.get("banner", "") or ""
            if p["state"] == "open":
                if node == "web-01" and p["port"] == 22 and "7.2p2" in b:
                    self._observe("web-ssh-old")
                if node == "test-01" and p["port"] == 21 and "2.3.4" in b:
                    self._observe("test-ftp-anon")
                if node == "db-01" and p["port"] == 5432:
                    self._observe("db-exposed")
        open_ports = [f"{p['port']}/{p['service']}" for p in result.get("ports", []) if p["state"] == "open"]
        await self.emit("red", "scan", f"Сканирование {node}: {', '.join(open_ports) or 'открытых портов нет'}",
                        visibility="red", node=node, actor=user, data={"engine": result.get("engine")})
        await self.save_state()
        await self.check_missions()
        return result

    async def red_web(self, user: User, node: str, port: int, path: str, params: dict) -> dict:
        res = await self.gateway.http(node, port, "GET", path, params, "red")
        body = res.get("body", "")
        if node == "web-01" and path.rstrip("/") == "/greet" and res["status"] == 200:
            val = " ".join(params.values()).lower()
            if ("<script" in val or "onerror=" in val or "<img" in val or "<svg" in val) and \
                    any(v and v in body for v in params.values()):
                self._observe("web-xss")
                res["note"] = "Payload reflected without encoding - XSS verified by the lab (proof recorded)."
        await self.emit("red", "web_test", f"HTTP GET {res.get('url', path)} -> {res['status']}"
                        + (" [ЗАБЛОКИРОВАНО WAF]" if res.get("waf_blocked") else ""), visibility="red", node=node, actor=user)
        await self.save_state()
        return res

    async def red_service_login(self, user: User, node: str, service: str, username: str, password: str) -> dict:
        username, password = username[:64], password[:64]
        if node == "db-01" and service == "db":
            out = await self.gateway.tcp_exchange("db-01", 5432, [f"AUTH {username} {password}", "QUIT"])
        elif node == "test-01" and service == "ftp":
            out = await self.gateway.tcp_exchange("test-01", 21, [f"USER {username}", f"PASS {password}", "QUIT"])
            if "230" in out:
                self._observe("test-ftp-anon")
        else:
            raise ActionError("проверка входа доступна только для db-01 (db) и test-01 (ftp)")
        ok = "AUTH OK" in out or "230 Login successful" in out
        await self.emit("red", "auth_test", f"Проверка пароля {service}://{username}@{node} -> {'УСПЕХ' if ok else 'неудача'}",
                        visibility="red", node=node, actor=user)
        await self.save_state()
        return {"success": ok, "transcript": out}

    async def red_config_analysis(self, user: User, node: str) -> list[dict]:
        """Automated misconfiguration checks (real requests through the gateway)."""
        self.gateway.check_node(node)
        checks: list[dict] = []

        async def http_check(n, port, path, title):
            try:
                r = await self.gateway.http(n, port, "GET", path, {}, "red")
                checks.append({"check": title, "target": f"{n}:{port}{path}", "status": r["status"],
                               "result": "EXPOSED" if r["status"] == 200 else "ok",
                               "snippet": r["body"][:160] if r["status"] == 200 else ""})
            except (GatewayBlocked, httpx.HTTPError) as exc:
                checks.append({"check": title, "target": f"{n}:{port}{path}", "status": None, "result": f"error: {exc}"})

        if node == "web-01":
            for path, title in (("/robots.txt", "robots.txt раскрывает пути"), ("/.env", "Открытый файл .env"),
                                ("/.git/config", "Открытые метаданные git"), ("/backup/", "Открытый каталог бэкапов")):
                await http_check(node, 80, path, title)
            try:
                r = await self.gateway.http(node, 80, "GET", "/greet", {"name": "test"}, "red")
                csp = "content-security-policy" in {k.lower() for k in r["headers"]}
                checks.append({"check": "Заголовок Content-Security-Policy", "target": "web-01:80/greet",
                               "status": r["status"], "result": "ok" if csp else "MISSING"})
                checks.append({"check": "Раскрытие версии сервера", "target": "web-01:80", "status": r["status"],
                               "result": r["headers"].get("server", "")})
            except (GatewayBlocked, httpx.HTTPError) as exc:
                checks.append({"check": "Заголовки HTTP", "target": "web-01:80", "result": f"error: {exc}"})
        elif node == "test-01":
            await http_check(node, 8080, "/files", "Список файлов с правами доступа")
            try:
                out = await self.gateway.tcp_exchange("test-01", 21, ["USER anonymous", "PASS guest@", "QUIT"])
                anon = "230" in out
                if anon:
                    self._observe("test-ftp-anon")
                checks.append({"check": "Анонимный FTP", "target": "test-01:21", "result": "ALLOWED" if anon else "denied",
                               "snippet": out[:160]})
            except (GatewayBlocked, OSError, asyncio.TimeoutError) as exc:
                checks.append({"check": "Анонимный FTP", "target": "test-01:21", "result": f"error: {exc}"})
        elif node == "db-01":
            try:
                out = await self.gateway.tcp_exchange("db-01", 5432, ["QUIT"])
                checks.append({"check": "База данных доступна из сети операторов", "target": "db-01:5432",
                               "result": "EXPOSED", "snippet": out[:160]})
                self._observe("db-exposed")
            except (GatewayBlocked, OSError, asyncio.TimeoutError) as exc:
                checks.append({"check": "База данных доступна из сети операторов", "target": "db-01:5432",
                               "result": f"недоступна ({exc})"})
        else:
            checks.append({"check": "Для этого узла нет автоматических проверок", "target": node, "result": "n/a"})
        await self.emit("red", "config_analysis", f"Анализ конфигурации {node} (проверок: {len(checks)})",
                        visibility="red", node=node, actor=user)
        await self.save_state()
        return checks

    async def submit_finding(self, user: User, node: str, category: str, evidence: str) -> dict:
        rid = self.state.get("round_id")
        if not rid:
            raise ActionError("Игра не идёт — начните игру, чтобы получать очки за находки")
        evidence = evidence.strip()[:4000]
        candidates = [(k, v) for k, v in self.state["vulns"].items()
                      if CATALOG[k]["node"] == node and CATALOG[k]["category"] == category]
        status, points, message, vuln_key = "rejected", 0, "Подходящая уязвимость не подтверждена.", None
        async with self.lock:
            for k, v in candidates:
                spec = CATALOG[k]
                ok = (v["flag"] in evidence) if spec["evidence"] == "flag" else (v.get("observed") and len(evidence) >= 10)
                if not ok:
                    continue
                vuln_key = k
                if v["captured"]:
                    status, message = "duplicate", "Уже захвачено."
                elif v["remediated"]:
                    status, message = "rejected", "Поздно — Blue Team уже исправила эту проблему."
                else:
                    v["captured"] = True
                    status = "accepted"
                    points = int(SEV_POINTS[spec["severity"]] * DIFF_MULT[self.state["difficulty"]])
                    message = f"Подтверждено: {spec['title']}"
                    self._stat("findings_ok")
                break
            else:
                if candidates and any(CATALOG[k]["evidence"] == "proof" for k, _ in candidates):
                    message = "Лаборатория ещё не зафиксировала, что ваш инструмент успешно проверил эту проблему."
            async with SessionLocal() as db:
                f = Finding(round_id=rid, user_id=user.id, node=node, category=category, evidence=evidence,
                            status=status, points=points, message=message,
                            vuln_id=self.state["vulns"][vuln_key]["id"] if vuln_key else None)
                db.add(f)
                if status == "accepted":
                    await db.execute(update(RoundVuln).where(RoundVuln.id == self.state["vulns"][vuln_key]["id"])
                                     .values(captured_at=utcnow()))
                await db.commit()
                fid = f.id
        if status == "accepted":
            await self.add_score("red", points, f"Finding: {CATALOG[vuln_key]['title']}", user)
            await self.emit("red", "finding", f"Находка принята: {CATALOG[vuln_key]['title']} (+{points})",
                            visibility="red", node=node, severity=CATALOG[vuln_key]["severity"], actor=user)
            await self.emit("system", "compromise", f"{node} ВЗЛОМАН: Red Team использовала уязвимость ({category})",
                            node=node, severity="critical")
            await self.state_changed("compromise", node, push=False)
            await self.check_missions()
            await self.maybe_finish()
        else:
            await self.emit("red", "finding", f"Находка {FINDING_RU.get(status, status)}: {category} на {node}", visibility="red", node=node,
                            actor=user)
        return {"id": fid, "status": status, "points": points, "message": message}

    # =================================================================== BLUE actions
    async def audit_node(self, user: User, node: str) -> dict:
        """Host-based audit through the node agent: reveals one unidentified issue per run (cooldown)."""
        if node not in ("web-01", "db-01", "test-01", "hp-01"):
            raise ActionError("Аудит доступен для web-01, db-01, test-01 и hp-01")
        cd = self.state.setdefault("audit_cooldown", {}).get(node, 0)
        if cd > time.time():
            raise ActionError(f"Агент аудита на {node} занят — повторите через {int(cd - time.time())} с")
        health = self.node_health.get(node, {})
        if not health.get("online"):
            raise ActionError(f"агент на {node} не в сети")
        self.state["audit_cooldown"][node] = time.time() + 25
        audited = set(self.state.setdefault("stats", {}).get("audited", []))
        audited.add(node)
        self.state["stats"]["audited"] = sorted(audited)
        cfg = build_node_configs(self.state).get(node, {})
        services = [{"port": int(p), "proto": s["proto"], "banner": s["banner"], "enabled": s["enabled"]}
                    for p, s in cfg.get("services", {}).items()]
        unknown = [k for k, v in self.state.get("vulns", {}).items()
                   if CATALOG[k]["node"] == node and not v["blue_found"] and not v["remediated"]]
        revealed = None
        if unknown:
            revealed = random.choice(unknown)
            await self._blue_identify(revealed, user, "host audit")
        await self.emit("blue", "audit", f"Аудит {node}: " + ("найдена проблема" if revealed else "новых проблем нет"),
                        visibility="blue", node=node, actor=user)
        await self.save_state()
        await self.check_missions()
        return {"node": node, "services": services, "live_ports": health.get("ports", {}),
                "new_issue": self._blue_vuln_view(revealed) if revealed else None,
                "remaining_unknown": max(0, len(unknown) - (1 if revealed else 0)) if user.role == "admin" else None}

    async def _blue_identify(self, key: str, user: User | None, how: str) -> bool:
        v = self.state.get("vulns", {}).get(key)
        if not v or v["blue_found"]:
            return False
        v["blue_found"] = True
        await self.add_score("blue", 40, f"Identified: {CATALOG[key]['title']}", user)
        await self.emit("blue", "identify", f"Проблема найдена ({how}): {CATALOG[key]['title']}", visibility="blue",
                        node=CATALOG[key]["node"], severity=CATALOG[key]["severity"], actor=user,
                        data={"key": key, "how": how})
        return True

    def _blue_vuln_view(self, key: str) -> dict:
        spec, v = CATALOG[key], self.state["vulns"][key]
        return {"key": key, "node": spec["node"], "category": spec["category"], "severity": spec["severity"],
                "title": spec["title"], "hint": spec["blue_hint"], "fix": spec["fix"], "action": spec["remediation"],
                "remediated": v["remediated"], "captured": v["captured"]}

    async def remediate(self, user: User, action: str) -> dict:
        key = REMEDIATIONS.get(action)
        if not key:
            raise ActionError(f"неизвестное исправление '{action}'")
        if not self.state.get("round_id"):
            raise ActionError("Игра не идёт")
        async with self.lock:
            v = self.state["vulns"].get(key)
            if not v or not v["blue_found"]:
                raise ActionError("Эта проблема ещё не обнаружена в вашей инфраструктуре. Сначала проведите аудит или расследование.")
            if v["remediated"]:
                raise ActionError("Уже исправлено")
            v["remediated"] = True
            if key == "db-exposed":
                self._add_fw_rule("db-01", 5432, user, auto=True)
            if key == "db-weak-auth":
                self.state["db_password"] = secrets.token_hex(16)
        spec = CATALOG[key]
        pts = int(SEV_POINTS[spec["severity"]] * DIFF_MULT[self.state["difficulty"]] * (0.3 if v["captured"] else 0.8))
        async with SessionLocal() as db:
            await db.execute(update(RoundVuln).where(RoundVuln.id == v["id"]).values(remediated_at=utcnow()))
            await db.commit()
        await self.state_changed("remediation", spec["node"])
        await self.add_score("blue", pts, f"Remediated: {spec['title']}", user)
        await self.emit("blue", "remediation", f"Исправление «{action}» применено на {spec['node']} (+{pts})",
                        visibility="blue", node=spec["node"], actor=user, severity="info")
        await self.emit("system", "config_change", f"Изменена конфигурация {spec['node']}", node=spec["node"])
        await self.check_missions()
        await self.maybe_finish()
        return {"ok": True, "points": pts, "vuln": self._blue_vuln_view(key)}

    def _add_fw_rule(self, node: str, port: int, user: User, auto: bool = False) -> dict:
        self.state["fw_seq"] = self.state.get("fw_seq", 0) + 1
        rule = {"id": self.state["fw_seq"], "node": node, "port": port, "action": "block",
                "source": "operator-net", "by": user.display_name, "ts": time.time(), "auto": auto}
        self.state.setdefault("firewall", []).append(rule)
        return rule

    async def firewall_add(self, user: User, node: str, port: int) -> dict:
        self.gateway.check_node(node)
        if NODES[node].get("virtual"):
            raise ActionError("нельзя фильтровать трафик к самому шлюзу")
        if port != 0 and port not in NODES[node]["ports"]:
            raise ActionError(f"на {node} нет порта {port}")
        if f"{node}:{port}" in CRITICAL_SERVICES or (port == 0 and node in ("web-01", "db-01")):
            raise ActionError(f"{node}:{port or 'все порты'} обслуживает бизнес-трафик — блокировка вызовет сбой "
                              "(нарушение SLA). Устраните причину уязвимости.")
        async with self.lock:
            if any(r["node"] == node and r["port"] == port for r in self.state.get("firewall", [])):
                raise ActionError("такое правило уже есть")
            rule = self._add_fw_rule(node, port, user)
        await self.state_changed("firewall", node, push=False)
        await self.emit("blue", "firewall", f"Межсетевой экран: запрет operator-net -> {node}:{port or 'все порты'}",
                        visibility="blue", node=node, actor=user)
        await self.emit("system", "config_change", f"Обновлена политика межсетевого экрана для {node}", node=node)
        return rule

    async def firewall_remove(self, user: User, rule_id: int) -> None:
        async with self.lock:
            rules = self.state.get("firewall", [])
            rule = next((r for r in rules if r["id"] == rule_id), None)
            if not rule:
                raise ActionError("правило не найдено")
            if rule.get("auto"):
                raise ActionError("это правило — часть исправления, его нельзя удалить")
            rules.remove(rule)
        await self.state_changed("firewall", rule["node"], push=False)
        await self.emit("blue", "firewall", f"Правило межсетевого экрана #{rule_id} удалено", visibility="blue", actor=user)

    async def set_service(self, user: User, node: str, port: int, enabled: bool) -> dict:
        self.gateway.check_node(node)
        sid = f"{node}:{port}"
        if port not in NODES[node]["ports"] or node in ("mon-01", "hp-01"):
            raise ActionError("неизвестная или неуправляемая служба")
        if sid in CRITICAL_SERVICES and not enabled:
            raise ActionError(f"{sid} критична для бизнеса, её нельзя остановить")
        async with self.lock:
            off = set(self.state.get("services_off", []))
            off.discard(sid) if enabled else off.add(sid)
            self.state["services_off"] = sorted(off)
        fixed = None
        key = SERVICE_FIXES.get(sid)
        if not enabled and key and self.state.get("vulns", {}).get(key, {}).get("blue_found") and \
                not self.state["vulns"][key]["remediated"]:
            fixed = await self.remediate(user, CATALOG[key]["remediation"])
        else:
            await self.state_changed("service", node)
        await self.emit("blue", "service", f"Служба {sid} {'запущена' if enabled else 'остановлена'}", visibility="blue",
                        node=node, actor=user)
        await self.emit("system", "config_change", f"Изменено состояние служб на {node}", node=node)
        return {"ok": True, "remediation": fixed}

    async def set_rule(self, user: User, rule: str, enabled: bool) -> None:
        if rule not in RULES:
            raise ActionError("неизвестное правило")
        if RULES[rule].get("locked") and not enabled:
            raise ActionError("это правило нельзя отключить")
        self.state.setdefault("rules", {})[rule] = enabled
        await self.state_changed("rules", push=False)
        await self.emit("blue", "detection_rule", f"Правило обнаружения «{RULES[rule]['title']}» {'включено' if enabled else 'выключено'}",
                        visibility="blue", actor=user)
        await self.check_missions()

    async def set_waf(self, user: User, enabled: bool) -> None:
        self.state["waf"] = enabled
        await self.state_changed("waf", "web-01", push=False)
        await self.emit("blue", "waf", f"WAF перед web-01 {'ВКЛЮЧЁН' if enabled else 'выключен'}",
                        visibility="blue", node="web-01", actor=user)
        await self.emit("system", "config_change", "Изменена политика WAF", node="fw-01")
        await self.check_missions()

    async def block_attacker(self, user: User, alert_id: int) -> dict:
        if self.state.get("block_cooldown_until", 0) > time.time():
            raise ActionError(f"блокировка снова доступна через {int(self.state['block_cooldown_until'] - time.time())} с")
        async with SessionLocal() as db:
            al = await db.get(Alert, alert_id)
            if not al or al.round_id != self.state.get("round_id"):
                raise ActionError("для блокировки нужен алерт текущей игры как обоснование")
        self.state["attacker_blocked_until"] = time.time() + 45
        self.state["block_cooldown_until"] = time.time() + 240
        self._stat("blocks")
        await self.state_changed("containment", push=False)
        await self.emit("blue", "containment", f"Источник атаки заблокирован на 45 с (основание: алерт #{alert_id})",
                        visibility="blue", actor=user, severity="high")
        await self.emit("system", "containment", "fw-01 блокирует трафик из сети операторов (45 с)",
                        node="fw-01", severity="high")
        return {"blocked_until": self.state["attacker_blocked_until"]}

    async def ack_alert(self, user: User, alert_id: int, status: str = "ack") -> dict:
        async with SessionLocal() as db:
            al = await db.get(Alert, alert_id)
            if not al:
                raise ActionError("алерт не найден")
            first = al.status == "new"
            al.status = status
            al.acked_by, al.acked_at = user.id, utcnow()
            await db.commit()
            data = alert_dict(al)
        pts = 0
        if first and al.round_id and al.round_id == self.state.get("round_id"):
            pts = ACK_POINTS.get(al.severity, 0)
            self._stat("acks")
            await self.add_score("blue", pts, f"Triage: {al.title}", user)
            reveal = list(RULE_REVEALS.get(al.rule, []))
            if al.rule == "sensitive_file" and al.details.get("reveals") and al.details.get("status") == 200:
                reveal.append(al.details["reveals"])
            if al.rule == "port_scan" and al.node == "db-01" and 5432 in al.details.get("ports", []):
                reveal.append("db-exposed")
            for key in reveal:
                if key in self.state.get("vulns", {}) and CATALOG[key]["node"] == al.node:
                    await self._blue_identify(key, user, f"alert #{al.id}")
            await self.save_state()
            await self.check_missions()
        await hub.broadcast({"type": "alert_update", "alert": data}, "blue")
        return {"alert": data, "points": pts}

    async def incident_created(self) -> None:
        self._stat("incidents")
        await self.save_state()
        await self.check_missions()

    # =================================================================== snapshot for UI
    def round_public(self) -> dict | None:
        if not self.state.get("round_id"):
            return None
        return {"id": self.state["round_id"], "difficulty": self.state.get("difficulty"),
                "mode": self.state.get("mode") or "cyber_war", "session_id": self.state.get("session_id"),
                "ai": self.state.get("ai"),
                "started_at": self.state.get("started_at"), "ends_at": self.state.get("ends_at"),
                "vulns_total": len(self.state.get("vulns", {}))}

    def vulns_for(self, role: str) -> list[dict]:
        out = []
        for k, v in self.state.get("vulns", {}).items():
            spec = CATALOG[k]
            if role == "admin":
                out.append({**self._blue_vuln_view(k), "observed": v["observed"], "blue_found": v["blue_found"],
                            "flag": v["flag"]})
            elif role == "blue" and v["blue_found"]:
                out.append(self._blue_vuln_view(k))
            elif role == "red" and v["captured"]:
                out.append({"key": k, "node": spec["node"], "category": spec["category"], "severity": spec["severity"],
                            "title": spec["title"], "remediated": v["remediated"], "captured": True})
        return out

    def snapshot(self, role: str) -> dict:
        nodes = []
        now = time.time()
        vulns = self.state.get("vulns", {})
        for nid, spec in NODES.items():
            h = self.node_health.get(nid, {})
            compromised = any(CATALOG[k]["node"] == nid and v["captured"] and not v["remediated"] for k, v in vulns.items())
            entry = {
                "id": nid, "name": spec["name"], "kind": spec["kind"], "ip": spec["ip"], "os": spec["os"],
                "ports": spec["ports"], "online": h.get("online", False), "latency_ms": h.get("latency_ms"),
                "live_ports": h.get("ports", {}), "compromised": compromised,
                "under_attack": now - self.node_last_alert.get(nid, 0) < 30,
                "firewall_rules": sum(1 for r in self.state.get("firewall", []) if r["node"] == nid),
                "waf": bool(self.state.get("waf")) if nid in ("web-01", "fw-01") else None,
                "services_off": [s.split(":")[1] for s in self.state.get("services_off", []) if s.startswith(nid + ":")],
            }
            if role in ("blue", "admin"):
                entry["open_issues"] = sum(1 for k, v in vulns.items()
                                           if CATALOG[k]["node"] == nid and v["blue_found"] and not v["remediated"])
                entry["fixed_issues"] = sum(1 for k, v in vulns.items() if CATALOG[k]["node"] == nid and v["remediated"])
            nodes.append(entry)
        st = self.state
        blocked = st.get("attacker_blocked_until", 0)
        return {
            "round": self.round_public(),
            "nodes": nodes,
            "links": [list(link) for link in LINKS],
            "vulns": self.vulns_for(role),
            "rules": {k: {**v, "enabled": bool(st.get("rules", {}).get(k, v["default"]) or v.get("locked"))}
                      for k, v in RULES.items()},
            "firewall": st.get("firewall", []) if role in ("blue", "admin") else [],
            "waf": bool(st.get("waf")) if role in ("blue", "admin") else None,
            "attacker_blocked_until": blocked if blocked > now else 0,
            "block_cooldown_until": st.get("block_cooldown_until", 0) if role in ("blue", "admin") else None,
            "audit_cooldown": st.get("audit_cooldown", {}) if role in ("blue", "admin") else {},
            "stats": st.get("stats", {}) if role == "admin" else {k: v for k, v in st.get("stats", {}).items()
                                                                 if k in ("scanned_nodes", "audited")},
            "remediations": [{"action": v["remediation"], "key": k} for k, v in CATALOG.items()] if role == "admin" else [],
            "fog_of_war": hub.fog_of_war,
            "players": hub.presence(),
            "lab_mode": settings.lab_mode,
        }

    async def security_score(self) -> int:
        """0..100: remediation coverage, detection coverage, perimeter controls, unresolved alerts."""
        vulns = self.state.get("vulns", {})
        rules = self.state.get("rules", {})
        rem = (sum(1 for v in vulns.values() if v["remediated"]) / len(vulns)) if vulns else 1.0
        det = sum(1 for k, v in RULES.items() if rules.get(k, v["default"]) or v.get("locked")) / len(RULES)
        perim = 0.5 * bool(self.state.get("waf")) + 0.5 * min(1, len(self.state.get("firewall", [])) / 2)
        comp = sum(1 for v in vulns.values() if v["captured"] and not v["remediated"])
        async with SessionLocal() as db:
            open_alerts = (await db.execute(select(func.count(Alert.id)).where(
                Alert.round_id == self.state.get("round_id"), Alert.status == "new"))).scalar() if vulns else 0
        score = 100 * (0.5 * rem + 0.25 * det + 0.25 * perim) - 8 * comp - min(15, open_alerts or 0)
        return max(0, min(100, round(score)))


def event_dict(ev: Event, actor_name: str | None = None) -> dict:
    return {"id": ev.id, "round_id": ev.round_id, "ts": iso(ev.ts), "team": ev.team, "kind": ev.kind,
            "visibility": ev.visibility, "node": ev.node, "severity": ev.severity, "title": ev.title,
            "actor": actor_name, "data": ev.data}


def alert_dict(a: Alert) -> dict:
    return {"id": a.id, "round_id": a.round_id, "ts": iso(a.ts), "rule": a.rule, "severity": a.severity,
            "node": a.node, "title": a.title, "details": a.details, "status": a.status,
            "acked_at": iso(a.acked_at)}


def lablog_dict(r: LabLog) -> dict:
    return {"id": r.id, "ts": iso(r.ts), "node": r.node, "type": r.type, "port": r.port, "src": r.src,
            "summary": r.summary, "data": r.data}


engine = LabEngine()
__all__ = ["engine", "ActionError", "GatewayBlocked", "event_dict", "alert_dict", "lablog_dict", "Incident"]
