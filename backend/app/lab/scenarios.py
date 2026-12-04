"""Training vulnerability catalog + node configuration builder.

The engine picks a random subset of the catalog for every round, generates
random flags, and turns the round state into the *real* configuration that is
pushed to every lab node (banners, enabled services, vulnerable code paths).
"""
from __future__ import annotations

import random
import secrets

SEV_POINTS = {"critical": 300, "high": 200, "medium": 120, "low": 60}
DIFF_MULT = {"easy": 1.0, "normal": 1.2, "hard": 1.5}
VULNS_PER_DIFFICULTY = {"easy": 5, "normal": 7, "hard": 10}
CATEGORIES = ["sqli", "xss", "authz", "secret-leak", "outdated", "weak-auth", "exposure", "permissions"]

# evidence: "flag"  -> Red must submit the secret value really extracted from the target
#           "proof" -> the gateway must have observed a successful verification by Red's tools
CATALOG: dict[str, dict] = {
    "web-sqli": dict(
        node="web-01", category="sqli", severity="critical", difficulty="medium", evidence="flag",
        title="SQL Injection in product search (/search?q=)",
        red_hint="The product search builds its SQL query by string concatenation. A secret lives in another table.",
        blue_hint="Product search on web-01 uses dynamic SQL.",
        remediation="parameterized_queries", fix="Use parameterized queries / prepared statements.",
    ),
    "web-xss": dict(
        node="web-01", category="xss", severity="high", difficulty="easy", evidence="proof",
        title="Reflected XSS in greeting service (/greet?name=)",
        red_hint="The greeting page echoes a query parameter back into HTML.",
        blue_hint="Greeting page on web-01 reflects user input without encoding.",
        remediation="output_encoding", fix="HTML-encode output and add a Content-Security-Policy.",
    ),
    "web-idor": dict(
        node="web-01", category="authz", severity="high", difficulty="easy", evidence="flag",
        title="Broken object level authorization (/api/profile/{id})",
        red_hint="The profile API trusts the id in the URL. Who is user #1?",
        blue_hint="Profile API on web-01 does not check object ownership.",
        remediation="enforce_authorization", fix="Enforce ownership checks on every object access.",
    ),
    "web-env": dict(
        node="web-01", category="secret-leak", severity="critical", difficulty="easy", evidence="flag",
        title="Environment file with test secrets published (/.env)",
        red_hint="Developers sometimes deploy their dotfiles.",
        blue_hint="A configuration dotfile is served by web-01.",
        remediation="remove_exposed_secrets", fix="Remove the file from the web root and rotate the leaked key.",
    ),
    "web-backup": dict(
        node="web-01", category="secret-leak", severity="high", difficulty="medium", evidence="flag",
        title="Forgotten backup with DB credentials (/backup/config.bak)",
        red_hint="robots.txt tells crawlers where not to look.",
        blue_hint="An old backup directory is browsable on web-01.",
        remediation="remove_backup_files", fix="Delete backups from the web root, deny directory listing.",
    ),
    "web-ssh-old": dict(
        node="web-01", category="outdated", severity="medium", difficulty="easy", evidence="proof",
        title="Outdated OpenSSH 7.2p2 on web-01",
        red_hint="Check service versions on the web server.",
        blue_hint="web-01 runs an outdated SSH daemon.",
        remediation="upgrade_ssh", fix="Upgrade OpenSSH to a supported version.",
    ),
    "db-weak-auth": dict(
        node="db-01", category="weak-auth", severity="critical", difficulty="medium", evidence="flag",
        title="Default database credentials (postgres/postgres)",
        red_hint="Database admins rarely change the defaults. Protocol: AUTH <user> <password>.",
        blue_hint="db-01 superuser still uses a default password.",
        remediation="rotate_db_password", fix="Set a strong unique password, disable default accounts.",
    ),
    "db-exposed": dict(
        node="db-01", category="exposure", severity="medium", difficulty="easy", evidence="proof",
        title="Database port 5432 reachable from operator network",
        red_hint="Is the database reachable from where you are?",
        blue_hint="db-01:5432 is reachable from the operator segment.",
        remediation="restrict_db_network", fix="Firewall the DB port so only the application tier can reach it.",
    ),
    "test-ftp-anon": dict(
        node="test-01", category="outdated", severity="high", difficulty="easy", evidence="proof",
        title="vsFTPd 2.3.4 with anonymous login on test-01",
        red_hint="The test server runs a very old FTP daemon.",
        blue_hint="test-01 FTP daemon is outdated and allows anonymous login.",
        remediation="upgrade_ftp", fix="Upgrade vsFTPd and disable anonymous access (or stop the service).",
    ),
    "test-perms": dict(
        node="test-01", category="permissions", severity="high", difficulty="medium", evidence="flag",
        title="World-readable config with API token (test-01:8080/files)",
        red_hint="The dev web server on the test box lists files with their permissions.",
        blue_hint="test-01 has a 0777 config file exposed by the dev web server.",
        remediation="fix_permissions", fix="chmod 640 the config, remove secrets from test hosts.",
    ),
}

REMEDIATIONS = {v["remediation"]: k for k, v in CATALOG.items()}


def new_flag() -> str:
    return "CLX{" + secrets.token_hex(8) + "}"


def pick_scenario(difficulty: str, rng: random.Random | None = None) -> list[str]:
    rng = rng or random.Random()
    n = VULNS_PER_DIFFICULTY.get(difficulty, 7)
    keys = list(CATALOG)
    # guarantee at least one issue per real server, then fill randomly
    chosen = {rng.choice([k for k in keys if CATALOG[k]["node"] == node]) for node in ("web-01", "db-01", "test-01")}
    rest = [k for k in keys if k not in chosen]
    rng.shuffle(rest)
    chosen.update(rest[: max(0, n - len(chosen))])
    return sorted(chosen)


def is_open(state: dict, key: str) -> bool:
    """A vulnerability is exploitable when active in the round and not remediated."""
    v = state.get("vulns", {}).get(key)
    return bool(v and v["active"] and not v.get("remediated"))


def build_node_configs(state: dict) -> dict[str, dict]:
    """Translate round state into the real configuration of every lab node."""
    flags = {k: v["flag"] for k, v in state.get("vulns", {}).items()}
    services_off = set(state.get("services_off", []))  # "node:port"
    rid = state.get("round_id")

    def svc(node: str, port: int, proto: str, banner: str) -> dict:
        return {"proto": proto, "banner": banner, "enabled": f"{node}:{port}" not in services_off}

    web = {
        "round": rid,
        "services": {
            "22": svc("web-01", 22, "ssh", "SSH-2.0-OpenSSH_7.2p2 Debian-5" if is_open(state, "web-ssh-old")
                      else "SSH-2.0-OpenSSH_9.6p1 Debian-3"),
            "80": svc("web-01", 80, "http", "nginx"),
        },
        "web": {
            "vulns": {
                "sqli": is_open(state, "web-sqli"),
                "xss": is_open(state, "web-xss"),
                "idor": is_open(state, "web-idor"),
                "env_leak": is_open(state, "web-env"),
                "backup": is_open(state, "web-backup"),
            },
            "flags": {"sqli": flags.get("web-sqli", ""), "idor": flags.get("web-idor", ""),
                      "env_leak": flags.get("web-env", ""), "backup": flags.get("web-backup", "")},
            "server_banner": "nginx/1.10.3" if state.get("vulns") else "nginx",
        },
    }
    db = {
        "round": rid,
        "services": {
            "22": svc("db-01", 22, "ssh", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"),
            "5432": svc("db-01", 5432, "pgemu", "LabDB 9.6.1 (PostgreSQL-compatible, emulated) ready"),
        },
        "db": {
            "user": "postgres",
            "password": "postgres" if is_open(state, "db-weak-auth") else state.get("db_password", secrets.token_hex(16)),
            "flag": flags.get("db-weak-auth", ""),
        },
    }
    ftp_old = is_open(state, "test-ftp-anon")
    test = {
        "round": rid,
        "services": {
            "21": svc("test-01", 21, "ftp", "vsFTPd 2.3.4" if ftp_old else "vsFTPd 3.0.5"),
            "22": svc("test-01", 22, "ssh", "SSH-2.0-OpenSSH_8.0"),
            "8080": svc("test-01", 8080, "http", "Jetty(9.2.z-SNAPSHOT)"),
        },
        "ftp": {"anonymous": ftp_old},
        "files": {"insecure": is_open(state, "test-perms"), "flag": flags.get("test-perms", "")},
    }
    hp = {
        "round": rid,
        "honeypot": True,
        "services": {
            "22": svc("hp-01", 22, "ssh", "SSH-2.0-OpenSSH_5.3"),
            "23": svc("hp-01", 23, "telnet", "Ubuntu 14.04.6 LTS"),
            "3389": svc("hp-01", 3389, "raw", ""),
        },
    }
    return {"web-01": web, "db-01": db, "test-01": test, "hp-01": hp}


CRITICAL_SERVICES = {"web-01:80", "db-01:5432"}  # business services Blue may not stop
SERVICE_FIXES = {"test-01:21": "test-ftp-anon", "test-01:8080": "test-perms", "web-01:22": "web-ssh-old"}


def _apply_russian_texts() -> None:
    """Player-facing texts (title, hints, fix) come from the Russian knowledge base; the English originals above
    stay as developer documentation of each scenario."""
    from ..game.kb import VULN_KB
    for key, spec in CATALOG.items():
        kb = VULN_KB.get(key)
        if kb:
            spec.update(title=kb["name"], red_hint=kb["red_hint"], blue_hint=kb["blue_hint"], fix="; ".join(kb["fix"]))


_apply_russian_texts()
