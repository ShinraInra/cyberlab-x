"""Lab gateway (fw-01): the ONLY path from players to the lab network.

* Targets are restricted to the static lab topology (no arbitrary hosts/IPs).
* Ports are restricted to an allowlist; the internal control port is never reachable.
* Blue Team firewall rules, WAF and attacker blocks are enforced here.
* No operating-system commands are executed except a fixed, argument-validated
  `nmap -sT` against a lab IP (optional, docker mode).
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
import shutil
import time
import urllib.parse
import xml.etree.ElementTree as ET
from typing import Awaitable, Callable

import httpx

from labsvc.topology import EMBEDDED_PORT_OFFSET, LAB_SUBNET, NODES, embedded_host

from ..config import get_settings

settings = get_settings()

# ports the operator scanner may probe (control port 9000 deliberately excluded)
SCAN_PORTS = [21, 22, 23, 25, 53, 80, 110, 139, 443, 445, 1514, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9100]
WEB_TARGETS = {("web-01", 80), ("test-01", 8080)}
SERVICE_NAMES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 139: "netbios",
                 443: "https", 445: "smb", 1514: "siem-agent", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
                 5900: "vnc", 6379: "redis", 8080: "http-alt", 8443: "https-alt", 9100: "collector-api"}

WAF_PATTERNS = [
    re.compile(r"('|%27)\s*(or|and|union)\b", re.I),
    re.compile(r"\bunion\b.+\bselect\b", re.I),
    re.compile(r"(--|#|/\*)\s*$"),
    re.compile(r"<\s*script|on(error|load|mouseover)\s*=|javascript:", re.I),
    re.compile(r"\bsleep\s*\(|\bbenchmark\s*\(", re.I),
]


class GatewayBlocked(Exception):
    pass


class LabGateway:
    def __init__(self, state_provider: Callable[[], dict]) -> None:
        self.state = state_provider
        self.nmap_path = shutil.which("nmap") if settings.use_nmap else None
        # fw-01 connection log: every operator connection attempt is reported to the SIEM
        self.sink: Callable[[list[dict]], Awaitable[int]] | None = None

    async def fwlog(self, events: list[dict]) -> None:
        if self.sink and events:
            now = time.time()
            for e in events:
                e.setdefault("ts", now)
                e.setdefault("src", "operator-net")
                e["via"] = "fw-01"
            await self.sink(events)

    @staticmethod
    def fw_event(node: str, port: int | None, result: str, **extra) -> dict:
        return {"type": "fw_conn", "node": node, "port": port, "result": result, **extra}

    # ---------------------------------------------------------------- addressing / policy
    @staticmethod
    def check_node(node: str) -> dict:
        spec = NODES.get(node)
        if not spec:
            raise GatewayBlocked(f"'{node}' is not part of the lab. Allowed targets: {', '.join(NODES)}")
        return spec

    @staticmethod
    def resolve(node: str, port: int) -> tuple[str, int]:
        if settings.lab_mode == "docker":
            return NODES[node]["ip"], port
        return embedded_host(node), port + EMBEDDED_PORT_OFFSET

    @staticmethod
    def node_by_ip(ip: str) -> str | None:
        for nid, spec in NODES.items():
            if spec["ip"] == ip:
                return nid
        return None

    @staticmethod
    def validate_ip(ip: str) -> str:
        """Only addresses inside the lab subnet are accepted (no external scanning)."""
        try:
            addr = ipaddress.ip_address(ip.strip())
        except ValueError as exc:
            raise GatewayBlocked(f"invalid IP address: {ip!r}") from exc
        if addr not in ipaddress.ip_network(LAB_SUBNET):
            raise GatewayBlocked(f"{ip} is outside the lab network {LAB_SUBNET} - external targets are forbidden")
        return str(addr)

    def _enforce(self, node: str, port: int | None, team: str) -> None:
        try:
            self._enforce_inner(node, port, team)
        except GatewayBlocked:
            if team == "red":
                asyncio.get_running_loop().create_task(self.fwlog([self.fw_event(node, port, "blocked")]))
            raise

    def _enforce_inner(self, node: str, port: int | None, team: str) -> None:
        st = self.state()
        if team == "red" and st.get("attacker_blocked_until", 0) > time.time():
            left = int(st["attacker_blocked_until"] - time.time())
            raise GatewayBlocked(f"connection reset: your address is blocked by Blue Team firewall ({left}s left)")
        if port is not None and team == "red":
            for rule in st.get("firewall", []):
                if rule["node"] == node and rule["port"] in (port, 0):
                    raise GatewayBlocked(f"filtered: {node}:{port} blocked by firewall rule #{rule['id']}")

    def port_filtered(self, node: str, port: int) -> bool:
        return any(r["node"] == node and r["port"] in (port, 0) for r in self.state().get("firewall", []))

    # ---------------------------------------------------------------- TCP
    async def tcp_exchange(self, node: str, port: int, send_lines: list[str] | None = None,
                           team: str = "red", timeout: float = 3.0) -> str:
        spec = self.check_node(node)
        if spec.get("virtual") or port not in spec["ports"]:
            raise GatewayBlocked(f"{node}:{port} is not an exposed lab service")
        self._enforce(node, port, team)
        host, real_port = self.resolve(node, port)
        if team == "red":
            await self.fwlog([self.fw_event(node, port, "allowed")])
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, real_port), timeout)
        out = []
        try:
            out.append(await self._read_some(reader, 1.0))
            for line in send_lines or []:
                writer.write((line + "\r\n").encode())
                await writer.drain()
                out.append(await self._read_some(reader, 1.5))
        finally:
            writer.close()
        return "".join(out).strip()

    @staticmethod
    async def _read_some(reader: asyncio.StreamReader, timeout: float) -> str:
        try:
            data = await asyncio.wait_for(reader.read(2048), timeout)
        except asyncio.TimeoutError:
            return ""
        return data.decode("utf-8", "replace")

    async def _probe(self, node: str, port: int, timeout: float) -> dict:
        host, real_port = self.resolve(node, port)
        res = {"port": port, "service": SERVICE_NAMES.get(port, "unknown"), "state": "closed", "banner": ""}
        if self.port_filtered(node, port):
            res["state"] = "filtered"
            return res
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, real_port), timeout)
        except (OSError, asyncio.TimeoutError):
            return res
        res["state"] = "open"
        try:
            if port in (80, 8080, 443, 8443, 9100):
                writer.write(b"HEAD / HTTP/1.0\r\nHost: lab\r\n\r\n")
                await writer.drain()
                raw = await self._read_some(reader, 1.5)
                m = re.search(r"^server:\s*(.+)$", raw, re.I | re.M)
                res["banner"] = m.group(1).strip() if m else raw.split("\r\n", 1)[0]
            else:
                raw = (await self._read_some(reader, 1.2)).strip()
                res["banner"] = raw.splitlines()[0] if raw else ""
        except (IndexError, OSError):
            pass
        finally:
            writer.close()
        return res

    # ---------------------------------------------------------------- scanning
    async def scan(self, node: str, ports: list[int] | None = None, team: str = "red", use_nmap: bool = False) -> dict:
        spec = self.check_node(node)
        self._enforce(node, None, team)
        if spec.get("virtual"):
            return {"node": node, "ip": spec["ip"], "engine": "gateway", "ports": [],
                    "note": "fw-01 is the lab gateway you are connected through; it exposes no services."}
        ports = sorted({p for p in (ports or SCAN_PORTS) if p in SCAN_PORTS})
        if use_nmap and self.nmap_path:
            try:
                return await self._nmap(node, ports)
            except Exception as exc:  # fall back to the built-in scanner
                result = await self._connect_scan(node, ports)
                result["note"] = f"nmap failed ({exc}); used built-in connect scanner"
                return result
        result = await self._connect_scan(node, ports)
        if use_nmap and not self.nmap_path:
            result["note"] = "nmap not installed in this backend; used built-in connect scanner"
        return result

    async def _connect_scan(self, node: str, ports: list[int]) -> dict:
        t0 = time.time()
        results = await asyncio.gather(*(self._probe(node, p, 1.5) for p in ports))
        await self.fwlog([self.fw_event(node, r["port"], r["state"]) for r in results])
        return {"node": node, "ip": NODES[node]["ip"], "engine": "cyberlab-connect-scanner",
                "duration": round(time.time() - t0, 2), "ports": list(results)}

    async def _nmap(self, node: str, ports: list[int]) -> dict:
        host, _ = self.resolve(node, 0)
        allowed = [p for p in ports if not self.port_filtered(node, p)]
        filtered = [p for p in ports if self.port_filtered(node, p)]
        offset = 0 if settings.lab_mode == "docker" else EMBEDDED_PORT_OFFSET
        if settings.lab_mode == "docker":
            self.validate_ip(host)
        t0 = time.time()
        out_ports = [{"port": p, "service": SERVICE_NAMES.get(p, "unknown"), "state": "filtered", "banner": ""}
                     for p in filtered]
        if allowed:
            args = [self.nmap_path, "-sT", "-sV", "--version-light", "-Pn", "-n", "--max-retries", "1",
                    "--host-timeout", "60s", "-p", ",".join(str(p + offset) for p in allowed), "-oX", "-", host]
            proc = await asyncio.create_subprocess_exec(*args, stdout=asyncio.subprocess.PIPE,
                                                        stderr=asyncio.subprocess.PIPE)
            try:
                stdout, _ = await asyncio.wait_for(proc.communicate(), 90)
            except asyncio.TimeoutError:
                proc.kill()
                raise RuntimeError("nmap timeout")
            root = ET.fromstring(stdout.decode())
            for p in root.iter("port"):
                port = int(p.get("portid")) - offset
                st = p.find("state").get("state")
                svc = p.find("service")
                banner = ""
                name = SERVICE_NAMES.get(port, "unknown")
                if svc is not None:
                    banner = " ".join(x for x in (svc.get("product"), svc.get("version"), svc.get("extrainfo")) if x)
                    name = svc.get("name") or name
                out_ports.append({"port": port, "service": name, "state": st, "banner": banner})
        out_ports.sort(key=lambda x: x["port"])
        await self.fwlog([self.fw_event(node, p["port"], p["state"], engine="nmap") for p in out_ports])
        return {"node": node, "ip": NODES[node]["ip"], "engine": "nmap -sT -sV", "duration": round(time.time() - t0, 2),
                "ports": out_ports}

    async def discover(self, team: str = "red") -> list[dict]:
        """Host discovery over the whole lab subnet (TCP probes, no ICMP privileges needed)."""
        self._enforce("fw-01", None, team)
        probe_ports = [22, 80, 21, 23, 5432, 8080, 1514]
        sem = asyncio.Semaphore(200)
        net = ipaddress.ip_network(LAB_SUBNET)

        async def probe_host(ip: str) -> dict | None:
            node = self.node_by_ip(ip)
            if node and NODES[node].get("virtual"):
                return {"ip": ip, "node": node, "via": "gateway", "open": []}
            if settings.lab_mode == "docker":
                host, offset = ip, 0
            else:
                host, offset = "127.66.0." + ip.rsplit(".", 1)[1], EMBEDDED_PORT_OFFSET
            found = []
            for port in probe_ports:
                if node and self.port_filtered(node, port):
                    continue
                async with sem:
                    try:
                        _, w = await asyncio.wait_for(asyncio.open_connection(host, port + offset), 0.4)
                        w.close()
                        found.append(port)
                    except (OSError, asyncio.TimeoutError):
                        pass
            if found:
                return {"ip": ip, "node": node, "via": "tcp", "open": found}
            return None

        hosts = await asyncio.gather(*(probe_host(str(ip)) for ip in net.hosts() if int(str(ip).rsplit(".", 1)[1]) <= 100))
        live = [h for h in hosts if h]
        await self.fwlog([{"type": "fw_sweep", "node": "fw-01", "port": None, "targets": "10.66.0.1-100",
                           "ports": probe_ports, "live": len(live)}])
        return live

    # ---------------------------------------------------------------- HTTP
    def waf_check(self, path: str, params: dict) -> str | None:
        if not self.state().get("waf"):
            return None
        blob = urllib.parse.unquote_plus(path + " " + " ".join(f"{k}={v}" for k, v in params.items()))
        for pat in WAF_PATTERNS:
            if pat.search(blob):
                return pat.pattern
        return None

    async def http(self, node: str, port: int, method: str, path: str, params: dict | None = None,
                   team: str = "red", user_agent: str = "CyberLab-Operator/1.0") -> dict:
        if (node, port) not in WEB_TARGETS:
            raise GatewayBlocked(f"HTTP testing is only allowed against {', '.join(f'{n}:{p}' for n, p in WEB_TARGETS)}")
        if method not in ("GET", "HEAD"):
            raise GatewayBlocked("only GET/HEAD requests are allowed in this lab")
        if not path.startswith("/") or "://" in path or len(path) > 512:
            raise GatewayBlocked("path must be a relative URL path starting with '/'")
        self._enforce(node, port, team)
        params = {str(k)[:64]: str(v)[:1024] for k, v in (params or {}).items()}
        if team == "red":
            await self.fwlog([self.fw_event(node, port, "allowed", proto="http")])
        if team == "red":
            blocked = self.waf_check(path, params)
            if blocked:
                await self.fwlog([self.fw_event(node, port, "waf_block", rule=blocked,
                                                query=urllib.parse.urlencode(params)[:300], path=path)])
                return {"status": 403, "headers": {"server": "CyberLab-WAF"}, "body": "Request blocked by WAF",
                        "waf_blocked": True, "rule": blocked, "elapsed_ms": 0}
        host, real_port = self.resolve(node, port)
        url = f"http://{host}:{real_port}{path}"
        t0 = time.time()
        async with httpx.AsyncClient(timeout=6, follow_redirects=False) as client:
            r = await client.request(method, url, params=params or None, headers={"User-Agent": user_agent})
        return {"status": r.status_code, "headers": {k: v for k, v in r.headers.items()},
                "body": r.text[:20000], "elapsed_ms": round((time.time() - t0) * 1000, 1),
                "url": f"http://{NODES[node]['ip']}:{port}{path}" + (("?" + urllib.parse.urlencode(params)) if params else "")}
