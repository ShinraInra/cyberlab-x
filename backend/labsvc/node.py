"""Lab node runtime: real TCP services + control API + log shipping.

One NodeRuntime runs per lab container (Docker mode) or in-process on a
127.66.0.X loopback address (embedded/dev mode). Services are real sockets:
nmap / the backend scanner really connect to them, banners really change when
Blue Team patches a node, and a disabled service really closes its port.
"""
from __future__ import annotations

import asyncio
import contextlib
import hmac
import logging
import time
from typing import Awaitable, Callable

import httpx
import uvicorn
from fastapi import FastAPI, Header, HTTPException, Request

from .topology import CONTROL_PORT, COLLECTOR_PORT, NODES
from .webapp import WebState, create_webapp

log = logging.getLogger("labsvc")


class QuietServer(uvicorn.Server):
    """uvicorn server that never touches process signal handlers (safe to nest)."""

    def install_signal_handlers(self) -> None:  # uvicorn < 0.29
        pass

    @contextlib.contextmanager
    def capture_signals(self):  # uvicorn >= 0.29
        yield


def make_server(app, host: str, port: int) -> QuietServer:
    cfg = uvicorn.Config(app, host=host, port=port, log_level="warning", access_log=False, lifespan="off",
                         server_header=False)
    return QuietServer(cfg)


# --------------------------------------------------------------------------- log shipping
class Shipper:
    """Buffers events and ships them in batches (node -> collector, collector -> backend)."""

    def __init__(self, url: str | None, token: str, sink: Callable[[list[dict]], Awaitable[None]] | None = None):
        self.url, self.token, self.sink = url, token, sink
        self.queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=5000)
        self.sent = 0
        self.failed = 0

    def push(self, event: dict) -> None:
        event.setdefault("ts", time.time())
        try:
            self.queue.put_nowait(event)
        except asyncio.QueueFull:
            self.failed += 1

    async def run(self) -> None:
        async with httpx.AsyncClient(timeout=5) as client:
            while True:
                batch = [await self.queue.get()]
                while not self.queue.empty() and len(batch) < 200:
                    batch.append(self.queue.get_nowait())
                for attempt in range(5):
                    try:
                        if self.sink is not None:
                            await self.sink(batch)
                        else:
                            r = await client.post(self.url, json={"events": batch}, headers={"X-Lab-Token": self.token})
                            r.raise_for_status()
                        self.sent += len(batch)
                        break
                    except Exception as exc:  # collector/backend not up yet -> retry
                        log.debug("ship failed (%s), retry %s", exc, attempt)
                        await asyncio.sleep(1 + attempt)
                else:
                    self.failed += len(batch)


# --------------------------------------------------------------------------- TCP services
async def _readline(reader: asyncio.StreamReader, timeout: float = 8.0) -> str | None:
    try:
        data = await asyncio.wait_for(reader.readline(), timeout)
    except (asyncio.TimeoutError, ConnectionError):
        return None
    if not data:
        return None
    return data[:512].decode("utf-8", "replace").strip()


class NodeRuntime:
    def __init__(self, node_id: str, host: str, port_offset: int, token: str, report: Callable[[dict], None]):
        self.node_id = node_id
        self.spec = NODES[node_id]
        self.host = host
        self.offset = port_offset
        self.token = token
        self.report = report
        self.config: dict = {"services": {}}
        self.servers: dict[int, asyncio.base_events.Server] = {}
        self.web_state = WebState()
        self.web_server: QuietServer | None = None
        self.started = time.time()
        self.lock = asyncio.Lock()

    # ---- helpers
    def _svc(self, port: int) -> dict:
        return self.config.get("services", {}).get(str(port), {})

    def _event(self, etype: str, port: int, src: str, **extra) -> None:
        self.report({"type": etype, "node": self.node_id, "port": port, "src": src,
                     "honeypot": bool(self.config.get("honeypot")), **extra})

    # ---- lifecycle
    async def apply_config(self, cfg: dict) -> None:
        async with self.lock:
            self.config = cfg
            if self.node_id == "web-01":
                self.web_state.apply(cfg.get("web", {}))
            for port in self.spec["ports"]:
                if str(port) not in cfg.get("services", {}):
                    continue  # port not managed by this runtime (e.g. collector API on mon-01)
                if self.node_id == "web-01" and port == 80:
                    await self._toggle_web(self._svc(port).get("enabled", True))
                    continue
                enabled = self._svc(port).get("enabled", True)
                if enabled and port not in self.servers:
                    await self._start_port(port)
                elif not enabled and port in self.servers:
                    srv = self.servers.pop(port)
                    srv.close()
                    with contextlib.suppress(Exception):
                        await asyncio.wait_for(srv.wait_closed(), 2)

    async def start(self) -> None:
        """Start with secure-by-default 'not configured' state; backend pushes the scenario."""
        default = {"services": {str(p): {"enabled": True, "proto": "raw", "banner": "service starting"}
                                for p in self.spec["ports"]}}
        await self.apply_config(default)

    async def _toggle_web(self, enabled: bool) -> None:
        if enabled and self.web_server is None:
            app = create_webapp(self.web_state, self.report)
            self.web_server = make_server(app, self.host, 80 + self.offset)
            asyncio.create_task(self.web_server.serve())
            for _ in range(50):
                if self.web_server.started:
                    break
                await asyncio.sleep(0.05)
        elif not enabled and self.web_server is not None:
            self.web_server.should_exit = True
            self.web_server = None
            await asyncio.sleep(0.3)

    async def _start_port(self, port: int) -> None:
        async def handler(reader, writer, _port=port):
            await self._handle(_port, reader, writer)

        try:
            srv = await asyncio.start_server(handler, self.host, port + self.offset, reuse_address=True)
            self.servers[port] = srv
        except OSError as exc:
            log.error("%s: cannot bind %s:%s (%s)", self.node_id, self.host, port + self.offset, exc)

    def status(self) -> dict:
        ports = {}
        for p in self.spec["ports"]:
            if self.node_id == "web-01" and p == 80:
                ports[str(p)] = self.web_server is not None
            elif str(p) in self.config.get("services", {}):
                ports[str(p)] = p in self.servers
        return {"node": self.node_id, "uptime": round(time.time() - self.started), "ports": ports,
                "round": self.config.get("round")}

    # ---- protocol handlers
    async def _handle(self, port: int, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername") or ("?", 0)
        src = peer[0]
        svc = self._svc(port)
        proto = svc.get("proto", "raw")
        banner = svc.get("banner", "")
        self._event("tcp_connect", port, src, proto=proto)
        try:
            if proto == "ssh":
                writer.write((banner + "\r\n").encode())
                await writer.drain()
                data = await _readline(reader, 3)
                if data:
                    self._event("service_data", port, src, proto=proto, data=data[:200])
            elif proto == "ftp":
                await self._ftp(port, src, banner, reader, writer)
            elif proto == "telnet":
                await self._telnet(port, src, banner, reader, writer)
            elif proto == "pgemu":
                await self._pgemu(port, src, banner, reader, writer)
            elif proto == "http":
                await self._http(port, src, reader, writer)
            else:  # raw / rdp / syslog: accept, capture first bytes
                if banner:
                    writer.write((banner + "\r\n").encode())
                    await writer.drain()
                try:
                    data = await asyncio.wait_for(reader.read(256), 2)
                except asyncio.TimeoutError:
                    data = b""
                if data:
                    self._event("service_data", port, src, proto=proto, data=data.decode("utf-8", "replace")[:200])
        except (ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            with contextlib.suppress(Exception):
                writer.close()

    async def _ftp(self, port, src, banner, reader, writer):
        writer.write(f"220 ({banner})\r\n".encode())
        await writer.drain()
        user = None
        for _ in range(20):
            line = await _readline(reader)
            if line is None:
                return
            cmd, _, arg = line.partition(" ")
            cmd = cmd.upper()
            if cmd == "USER":
                user = arg
                writer.write(b"331 Please specify the password.\r\n")
            elif cmd == "PASS":
                ok = (user or "").lower() in ("anonymous", "ftp") and self.config.get("ftp", {}).get("anonymous")
                self._event("auth_attempt", port, src, proto="ftp", user=user, success=bool(ok))
                writer.write(b"230 Login successful.\r\n" if ok else b"530 Login incorrect.\r\n")
            elif cmd == "SYST":
                writer.write(b"215 UNIX Type: L8\r\n")
            elif cmd == "QUIT":
                writer.write(b"221 Goodbye.\r\n")
                await writer.drain()
                return
            else:
                writer.write(b"502 Command not implemented.\r\n")
            await writer.drain()

    async def _telnet(self, port, src, banner, reader, writer):
        writer.write(f"{banner}\r\nlogin: ".encode())
        await writer.drain()
        user = await _readline(reader)
        if user is None:
            return
        writer.write(b"Password: ")
        await writer.drain()
        pw = await _readline(reader)
        self._event("auth_attempt", port, src, proto="telnet", user=user, password=pw, success=False)
        writer.write(b"\r\nLogin incorrect\r\n")
        await writer.drain()

    async def _pgemu(self, port, src, banner, reader, writer):
        """Emulated database auth protocol: 'AUTH <user> <password>'."""
        writer.write((banner + "\r\n").encode())
        await writer.drain()
        db = self.config.get("db", {})
        for _ in range(10):
            line = await _readline(reader)
            if line is None:
                return
            parts = line.split()
            if len(parts) == 3 and parts[0].upper() == "AUTH":
                ok = parts[1] == db.get("user", "postgres") and hmac.compare_digest(parts[2], db.get("password", ""))
                self._event("auth_attempt", port, src, proto="db", user=parts[1], success=ok)
                if ok:
                    writer.write(f"AUTH OK role=superuser motd={db.get('flag', '')}\r\n".encode())
                else:
                    writer.write(b"AUTH FAIL password authentication failed\r\n")
            elif parts and parts[0].upper() == "QUIT":
                return
            else:
                writer.write(b"ERR unknown command (use: AUTH <user> <password>)\r\n")
            await writer.drain()

    async def _http(self, port, src, reader, writer):
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        except (asyncio.TimeoutError, asyncio.LimitOverrunError, asyncio.IncompleteReadError):
            return
        first = head.split(b"\r\n", 1)[0].decode("latin-1", "replace")
        parts = first.split(" ")
        method, path = (parts[0], parts[1]) if len(parts) >= 2 else ("GET", "/")
        files = self.config.get("files", {})
        server = self._svc(port).get("banner", "Jetty(9.2.z-SNAPSHOT)")
        status, body = 200, ""
        if path == "/":
            body = "<h1>Test server - dev build</h1><a href='/files'>files</a>"
        elif path == "/files":
            perm = "-rwxrwxrwx" if files.get("insecure") else "-rw-r-----"
            body = (f"<pre>{perm} 1 root root  612 config.yml\n-rw-r--r-- 1 root root 1201 README\n</pre>")
        elif path == "/files/config.yml":
            if files.get("insecure"):
                body = f"service: billing\napi_token: {files.get('flag', '')}\nmode: test\n"
            else:
                status, body = 403, "Forbidden: insufficient permissions"
        elif path == "/files/README":
            body = "Internal test server. Do not expose."
        else:
            status, body = 404, "Not Found"
        self._event("http_access", port, src, method=method, path=path.split("?")[0],
                    query=path.partition("?")[2], status=status)
        reason = {200: "OK", 403: "Forbidden", 404: "Not Found"}[status]
        raw = (f"HTTP/1.1 {status} {reason}\r\nServer: {server}\r\nContent-Type: text/html\r\n"
               f"Content-Length: {len(body.encode())}\r\nConnection: close\r\n\r\n{body}")
        writer.write(raw.encode())
        await writer.drain()


def create_control_app(runtime: NodeRuntime) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def check(token: str | None):
        if not token or not hmac.compare_digest(token, runtime.token):
            raise HTTPException(401, "bad lab token")

    @app.get("/__lab/health")
    async def health():
        return {"ok": True, **runtime.status()}

    @app.put("/__lab/config")
    async def put_config(request: Request, x_lab_token: str | None = Header(None)):
        check(x_lab_token)
        await runtime.apply_config(await request.json())
        return {"ok": True, **runtime.status()}

    return app


# --------------------------------------------------------------------------- collector (mon-01)
def create_collector_app(token: str, forward: Shipper, stats: dict) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.get("/health")
    async def health():
        return {"ok": True, "node": "mon-01", **stats, "forwarded": forward.sent, "dropped": forward.failed}

    @app.post("/ingest")
    async def ingest(request: Request, x_lab_token: str | None = Header(None)):
        if not x_lab_token or not hmac.compare_digest(x_lab_token, token):
            raise HTTPException(401, "bad lab token")
        payload = await request.json()
        events = payload.get("events", [])[:500]
        for ev in events:
            ev["collector"] = "mon-01"
            forward.push(ev)
        stats["received"] = stats.get("received", 0) + len(events)
        if stats.get("syslog"):
            _syslog(stats["syslog"], events)
        return {"ok": True, "accepted": len(events)}

    return app


def _syslog(target: str, events: list[dict]) -> None:
    """Optional: forward events to a Wazuh manager / SIEM as JSON syslog over UDP."""
    import json
    import socket

    host, _, port = target.partition(":")
    with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for ev in events:
            s.sendto(f"<134>cyberlabx: {json.dumps(ev)}".encode()[:1400], (host, int(port or 514)))


async def run_node(node_id: str, host: str, offset: int, token: str, collector_url: str) -> NodeRuntime:
    shipper = Shipper(collector_url, token)
    asyncio.create_task(shipper.run())
    rt = NodeRuntime(node_id, host, offset, token, shipper.push)
    await rt.start()
    ctrl = make_server(create_control_app(rt), host, CONTROL_PORT + offset)
    asyncio.create_task(ctrl.serve())
    return rt


async def run_collector(host: str, offset: int, token: str, backend_url: str | None,
                        sink: Callable[[list[dict]], Awaitable[None]] | None = None,
                        syslog: str | None = None) -> NodeRuntime:
    forward = Shipper(f"{backend_url}/api/internal/lab-events" if backend_url else None, token, sink)
    asyncio.create_task(forward.run())
    stats: dict = {"syslog": syslog}
    srv = make_server(create_collector_app(token, forward, stats), host, COLLECTOR_PORT + offset)
    asyncio.create_task(srv.serve())
    # mon-01 also exposes an agent-enrollment port (1514) like a real SIEM
    rt = NodeRuntime("mon-01", host, offset, token, forward.push)
    await rt.apply_config({"services": {"1514": {"enabled": True, "proto": "raw", "banner": "CYBERLAB-AGENT-ENROLL v1"}}})
    return rt
