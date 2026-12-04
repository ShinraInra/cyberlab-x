"""Static description of the CYBERLAB X training network.

Shared by the backend (gateway / engine) and by the lab node services.
All addresses live in the isolated, Docker-internal network 10.66.0.0/24.
"""
from __future__ import annotations

LAB_SUBNET = "10.66.0.0/24"

# kind -> used by UI icons; ports -> logical service ports exposed by the node
NODES: dict[str, dict] = {
    "fw-01": {
        "name": "Межсетевой экран / шлюз",
        "kind": "firewall",
        "ip": "10.66.0.2",
        "ports": [],
        "virtual": True,  # implemented inside the backend (all operator traffic passes through it)
        "os": "CyberLab Gateway",
    },
    "web-01": {
        "name": "Веб-сервер",
        "kind": "web",
        "ip": "10.66.0.10",
        "ports": [22, 80],
        "os": "Debian 9 (training image)",
    },
    "db-01": {
        "name": "Сервер базы данных",
        "kind": "database",
        "ip": "10.66.0.20",
        "ports": [22, 5432],
        "os": "Ubuntu 16.04 (training image)",
    },
    "test-01": {
        "name": "Тестовый сервер",
        "kind": "test",
        "ip": "10.66.0.30",
        "ports": [21, 22, 8080],
        "os": "CentOS 6 (training image)",
    },
    "hp-01": {
        "name": "Ловушка (honeypot)",
        "kind": "honeypot",
        "ip": "10.66.0.40",
        "ports": [22, 23, 3389],
        "os": "Windows Server 2008 (decoy)",
    },
    "mon-01": {
        "name": "Сервер мониторинга",
        "kind": "monitoring",
        "ip": "10.66.0.50",
        "ports": [1514, 9100],
        "os": "CyberLab Log Collector",
    },
}

LINKS: list[tuple[str, str]] = [
    ("fw-01", "web-01"),
    ("fw-01", "db-01"),
    ("fw-01", "test-01"),
    ("fw-01", "hp-01"),
    ("web-01", "db-01"),
    ("web-01", "mon-01"),
    ("db-01", "mon-01"),
    ("test-01", "mon-01"),
    ("hp-01", "mon-01"),
]

CONTROL_PORT = 9000  # internal control API of every real node (token protected)
COLLECTOR_PORT = 9100  # log collector on mon-01

# Embedded mode (no Docker): every node binds to its own loopback address
# 127.66.0.X and logical ports are shifted by this offset so no root is needed.
EMBEDDED_PORT_OFFSET = 20000


def embedded_host(node_id: str) -> str:
    last = NODES[node_id]["ip"].rsplit(".", 1)[1]
    return f"127.66.0.{last}"


def real_nodes() -> list[str]:
    return [n for n, d in NODES.items() if not d.get("virtual")]
