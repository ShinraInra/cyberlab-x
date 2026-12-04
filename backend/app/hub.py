"""WebSocket hub: presence + real-time fan-out with per-team visibility."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field

from fastapi import WebSocket

log = logging.getLogger("cyberlab.hub")


@dataclass(eq=False)
class Client:
    ws: WebSocket
    user_id: int
    username: str
    display_name: str
    role: str
    connected_at: float = field(default_factory=time.time)


class Hub:
    def __init__(self) -> None:
        self.clients: set[Client] = set()
        self.lock = asyncio.Lock()
        self.fog_of_war = True

    def __len__(self) -> int:
        return len(self.clients)

    async def add(self, client: Client) -> None:
        async with self.lock:
            self.clients.add(client)
        await self.broadcast_presence()

    async def remove(self, client: Client) -> None:
        async with self.lock:
            self.clients.discard(client)
        await self.broadcast_presence()

    def presence(self) -> list[dict]:
        seen: dict[int, dict] = {}
        for c in self.clients:
            seen[c.user_id] = {"user_id": c.user_id, "username": c.username, "display_name": c.display_name,
                               "role": c.role, "since": c.connected_at}
        return sorted(seen.values(), key=lambda x: x["role"])

    def online_roles(self) -> set[str]:
        return {c.role for c in self.clients}

    def can_see(self, client: Client, visibility: str) -> bool:
        if visibility == "all" or client.role == "admin":
            return True
        if not self.fog_of_war and visibility in ("red", "blue"):
            return True
        return client.role == visibility

    async def send(self, client: Client, message: dict) -> None:
        try:
            await client.ws.send_text(json.dumps(message, default=str))
        except Exception:
            async with self.lock:
                self.clients.discard(client)

    async def broadcast(self, message: dict, visibility: str = "all", strict: bool = False) -> None:
        """strict=True ignores fog-of-war setting (e.g. team chat is always private)."""
        targets = []
        for c in list(self.clients):
            if strict:
                ok = visibility == "all" or c.role in (visibility, "admin")
            else:
                ok = self.can_see(c, visibility)
            if ok:
                targets.append(c)
        await asyncio.gather(*(self.send(c, message) for c in targets))

    async def send_user(self, user_id: int, message: dict) -> None:
        """Deliver a private message to every open connection of one user."""
        await asyncio.gather(*(self.send(c, message) for c in list(self.clients) if c.user_id == user_id))

    def set_role(self, user_id: int, role: str) -> None:
        for c in self.clients:
            if c.user_id == user_id:
                c.role = role

    async def broadcast_presence(self) -> None:
        await self.broadcast({"type": "presence", "players": self.presence()})


hub = Hub()
