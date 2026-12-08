"""WorldSkills-style Championship mode (Cyber Security).

A competition-shaped test project on a synthetic, isolated stand:

  A. Администрирование и защита сервера      25  (measurable, checked on real files)
  B. Аудит защищённости веб-приложения       20  (flags from the lab hospital target)
  C. Расследование инцидента                 20  (answers from real artefacts: logs, PCAP)
  D. Реагирование и восстановление           20  (real state: firewall, cron, accounts, hospital fixes)
  E. Отчёт                                    15  (structure + facts; judgement in a real event)

Everything is synthetic. The "server" srv-web01 is a directory tree in the player's
home that they edit with real shell tools (vim, chmod, tar, sha256sum...). The
firewall is graded by EVALUATING the iptables-save rules against test packets, not
by text matching. Evidence (auth.log, access.log, capture.pcap) is generated
deterministically per install, so the answers are fixed for that install.

Domains use .example, external IPs use documentation ranges (RFC 5737) - nothing
real is referenced or contacted. The only network call is to the lab hospital.
"""
from __future__ import annotations

import hashlib
import io
import ipaddress
import json
import os
import random
import shutil
import struct
import tarfile
import threading
import time
import zipfile
from pathlib import Path

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response

HOME = Path(os.environ.get("TERM_WORKDIR", os.path.expanduser("~")))
ROOT = HOME / "champ"
SRV = ROOT / "srv-web01"
EVD = ROOT / "evidence"
STATE_DIR = HOME / ".champ"
STATE = STATE_DIR / "state.json"
HISTORY = STATE_DIR / "history.json"
HOSPITAL = os.environ.get("HOSPITAL_INTERNAL", "http://hospital:8070")
TARGET = "127.0.0.1:8070" if os.environ.get("LOCAL_MODE") == "1" else "hospital:8070"   # address used in texts
OPS_TOKEN = os.environ.get("OPS_TOKEN", "")
SEED = os.environ.get("TERM_TOKEN", "") + "|champ-v1"
DURATION_MIN = 240
router = APIRouter(prefix="/champ", tags=["championship"])
_lock = threading.Lock()

MGMT_NET = "10.66.0.0/24"
SRV_IP = "10.66.0.40"


# =========================================================================== scenario facts (deterministic)
def facts() -> dict:
    r = random.Random(SEED)
    f = {
        "attacker_ip": f"203.0.113.{r.randint(20, 230)}",
        "exfil_domain": r.choice(["upd-cdn-sync.example", "static-telemetry.example", "files-mirror-cdn.example"]),
        "exfil_ip": f"198.51.100.{r.randint(20, 230)}",
        "exfil_file": r.choice(["patients_export_q4.csv", "reg_dump_2026.csv", "med_cards_full.csv"]),
        "fails": r.randint(37, 64),
        "user": "deploy",
        "success": f"03:{r.randint(10, 29):02d}:{r.randint(0, 59):02d}",
        "admin_key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + "".join(r.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(43)) + " admin@soc-ws",
    }
    f["script"] = ("#!/bin/sh\n# CYBERLAB X synthetic artefact - harmless, does nothing real\n"
                   f"# beacon id {r.randint(100000, 999999)}\n"
                   f"echo \"sync to {f['exfil_domain']}\" > /dev/null\n")
    f["script_sha256"] = hashlib.sha256(f["script"].encode()).hexdigest()
    f["cron_bad"] = f"*/10 * * * * /bin/sh /tmp/.cache/u.sh >/dev/null 2>&1"
    f["cron_path"] = "/var/spool/cron/crontabs/deploy"
    return f


# =========================================================================== stand generation
def _loc(text: str) -> str:
    """Local (no Docker) mode: the target is reached at 127.0.0.1:8070 instead of hospital:8070."""
    return text.replace("hospital:8070", TARGET) if TARGET != "hospital:8070" else text


def _w(p: Path, text: str, mode: int = 0o644):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(_loc(text))
    os.chmod(p, mode)


def build_stand(base: Path, f: dict) -> None:
    """Write the insecure server tree + evidence under base (srv-web01/, evidence/, keys/)."""
    srv, evd = base / "srv-web01", base / "evidence"
    if base.exists():
        shutil.rmtree(base)
    _w(srv / "etc/ssh/sshd_config",
       "# srv-web01 - OpenSSH server configuration\nPort 22\nListenAddress 0.0.0.0\n"
       "PermitRootLogin yes\nPasswordAuthentication yes\nPubkeyAuthentication yes\n"
       "MaxAuthTries 10\nX11Forwarding yes\nUsePAM yes\nSubsystem sftp /usr/lib/openssh/sftp-server\n")
    (srv / "home/admin/.ssh").mkdir(parents=True)
    os.chmod(srv / "home/admin/.ssh", 0o755)
    _w(srv / "home/admin/.bashrc", "# admin\n")
    _w(srv / "etc/iptables/rules.v4",
       "# srv-web01 firewall (iptables-save format). Сейчас открыто всё.\n*filter\n:INPUT ACCEPT [0:0]\n"
       ":FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n")
    _w(srv / "etc/sudoers.d/90-staff", "admin ALL=(ALL:ALL) ALL\nintern ALL=(ALL) NOPASSWD: ALL\n", 0o440)
    _w(srv / "etc/services.enabled",
       "# одна служба на строку; строка = служба включена при загрузке\nsshd\nnginx\npostgresql\ncron\nrsyslog\ntelnet\nvsftpd\n")
    _w(srv / "etc/shadow",
       "root:$6$Qx1$Hn1.lab.synthetic.hash.root:20430:0:99999:7:::\n"
       "admin:$6$Zp7$Ka9.lab.synthetic.hash.admin:20430:0:99999:7:::\n"
       "deploy:$6$Lm3$Dq2.lab.synthetic.hash.deploy:20401:0:99999:7:::\n"
       "intern:$6$Rt5$Bb8.lab.synthetic.hash.intern:20422:0:99999:7:::\n"
       "postgres:*:20400:0:99999:7:::\nwww-data:*:20400:0:99999:7:::\n", 0o644)
    _w(srv / "etc/passwd",
       "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000:Admin:/home/admin:/bin/bash\n"
       "deploy:x:1001:1001:Deploy:/home/deploy:/bin/bash\nintern:x:1002:1002:Intern:/home/intern:/bin/bash\n"
       "postgres:x:110:115::/var/lib/postgresql:/usr/sbin/nologin\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n")
    _w(srv / "etc/login.defs", "# password aging / policy\nPASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_MIN_LEN\t6\nPASS_WARN_AGE\t7\n")
    _w(srv / "etc/rsyslog.d/50-default.conf", "*.*;auth,authpriv.none\t-/var/log/syslog\nauth,authpriv.*\t/var/log/auth.log\n")
    _w(srv / "opt/scripts/backup.sh", "#!/bin/sh\n# nightly site backup\ntar czf /backups/www-$(date +%F).tar.gz /var/www/html\n", 0o777)
    _w(srv / "var/www/html/index.html", "<!doctype html><title>Горбольница №7</title><h1>Горбольница №7 — запись к врачу</h1>\n")
    _w(srv / "var/www/html/contacts.html", "<h1>Контакты</h1><p>Регистратура: 8-800-000-00-00 (учебный номер)</p>\n")
    (srv / "backups").mkdir(parents=True)
    _w(srv / f.get("cron_path", "/var/spool/cron/crontabs/deploy").lstrip("/"),
       "# m h dom mon dow command\n0 3 * * * /opt/scripts/backup.sh\n" + f["cron_bad"] + "\n", 0o600)
    _w(srv / "tmp/.cache/u.sh", f["script"], 0o755)
    _w(base / "keys/admin_ed25519.pub", f["admin_key"] + "\n")
    _w(base / "keys/hospital_ops.token", (OPS_TOKEN or "нет-токена-задайте-OPS_TOKEN") + "\n", 0o600)
    _w(base / "keys/README.txt",
       "admin_ed25519.pub   — открытый ключ администратора для srv-web01 (модуль A3)\n"
       "hospital_ops.token  — токен консоли администратора сайта больницы (модуль D5):\n"
       "  curl -s -H \"X-Ops-Token: $(cat hospital_ops.token)\" http://hospital:8070/ops/hardening\n"
       "  curl -s -X PUT -H \"X-Ops-Token: $(cat hospital_ops.token)\" -H 'Content-Type: application/json' \\\n"
       "       -d '{\"ключ\": true}' http://" + TARGET + "/ops/hardening\n")

    # ------------------------------------------------ evidence
    r = random.Random(SEED + "|logs")
    lines = []
    pid = 21000

    def at(h, m, s):
        return f"Dec  5 {h:02d}:{m:02d}:{s:02d} srv-web01"
    for i in range(14):
        h, m, s = r.randint(0, 2), r.randint(0, 59), r.randint(0, 59)
        pid += 7
        lines.append((h, m, s, f"sshd[{pid}]: Accepted publickey for admin from 10.66.0.5 port {r.randint(40000, 60000)} ssh2: ED25519 SHA256:lab"))
    for ip in ("192.0.2.77", "192.0.2.140", "198.51.100.3"):
        for j in range(r.randint(2, 4)):
            h, m, s = r.randint(0, 4), r.randint(0, 59), r.randint(0, 59)
            pid += 3
            lines.append((h, m, s, f"sshd[{pid}]: Failed password for invalid user {r.choice(['oracle', 'git', 'pi'])} from {ip} port {r.randint(30000, 60000)} ssh2"))
    sh, sm, ss = (int(x) for x in f["success"].split(":"))
    t0 = sh * 3600 + sm * 60 + ss - f["fails"] * 3 - 5
    users = ["root", "admin", "test", "ubuntu", "deploy", "postgres"]
    for k in range(f["fails"]):
        t = t0 + k * 3
        u = r.choice(users)
        inv = "" if u in ("root", "admin", "deploy", "postgres") else "invalid user "
        pid += 1
        lines.append((t // 3600, t // 60 % 60, t % 60, f"sshd[{pid}]: Failed password for {inv}{u} from {f['attacker_ip']} port {r.randint(30000, 60000)} ssh2"))
    pid += 5
    lines.append((sh, sm, ss, f"sshd[{pid}]: Accepted password for deploy from {f['attacker_ip']} port {r.randint(30000, 60000)} ssh2"))
    lines.append((sh, sm, ss, f"sshd[{pid}]: pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)"))
    t = sh * 3600 + sm * 60 + ss + 95
    lines.append((t // 3600, t // 60 % 60, t % 60, f"crontab[{pid + 40}]: (deploy) REPLACE (deploy)"))
    for i in range(6):
        h, m, s = r.randint(3, 5), r.randint(0, 59), r.randint(0, 59)
        lines.append((h, m, s, f"CRON[{pid + 100 + i}]: pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"))
    lines.sort()
    _w(evd / "auth.log", "\n".join(f"{at(h, m, s)} {x}" for h, m, s, x in lines) + "\n")

    acc = []
    paths = ["/", "/doctors", "/appointment", "/static/logo.webp", "/contacts.html"]
    for i in range(160):
        h, m, s = r.randint(0, 5), r.randint(0, 59), r.randint(0, 59)
        ip = f"10.66.{r.choice([0, 0, 1])}.{r.randint(2, 99)}"
        acc.append((h, m, s, f'{ip} - - [05/Dec/2026:{h:02d}:{m:02d}:{s:02d} +0300] "GET {r.choice(paths)} HTTP/1.1" 200 {r.randint(400, 9000)} "-" "Mozilla/5.0"'))
    for p in ["/.env", "/wp-login.php", "/admin", "/backup.zip", "/.git/config", "/phpmyadmin/"]:
        h, m, s = 2, r.randint(40, 59), r.randint(0, 59)
        acc.append((h, m, s, f'{f["attacker_ip"]} - - [05/Dec/2026:{h:02d}:{m:02d}:{s:02d} +0300] "GET {p} HTTP/1.1" 404 162 "-" "Mozilla/5.0 (scanner-lab)"'))
    acc.sort()
    _w(evd / "access.log", "\n".join(x for *_, x in acc) + "\n")
    (evd / "capture.pcap").write_bytes(make_pcap(f))
    _w(evd / "README.txt",
       "Материалы расследования srv-web01 (5 декабря 2026, время сервера MSK).\n"
       "  auth.log     — журнал аутентификации (sshd, cron)\n  access.log   — журнал веб-сервера nginx\n"
       "  capture.pcap — сетевой дамп с зеркального порта коммутатора (tcpdump -r capture.pcap -nn -A)\n"
       "Скрипты и crontab — в ../srv-web01. Все данные учебные и синтетические.\n")


# =========================================================================== PCAP writer (real libpcap format)
def _csum(b: bytes) -> int:
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def _ip(src, dst, proto, payload, ident):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0x4000, 64, proto, 0,
                      ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    hdr = hdr[:10] + struct.pack("!H", _csum(hdr)) + hdr[12:]
    return hdr + payload


def _l4sum(src, dst, proto, seg):
    ph = ipaddress.IPv4Address(src).packed + ipaddress.IPv4Address(dst).packed + struct.pack("!BBH", 0, proto, len(seg))
    return _csum(ph + seg)


def _udp(src, dst, sp, dp, data):
    seg = struct.pack("!HHHH", sp, dp, 8 + len(data), 0) + data
    c = _l4sum(src, dst, 17, seg)
    return seg[:6] + struct.pack("!H", c) + seg[8:]


def _tcp(src, dst, sp, dp, seq, ack, flags, data=b""):
    seg = struct.pack("!HHIIBBHHH", sp, dp, seq, ack, 5 << 4, flags, 64240, 0, 0) + data
    c = _l4sum(src, dst, 6, seg)
    return seg[:16] + struct.pack("!H", c) + seg[18:]


def _dns_q(name, qid, answer_ip=None):
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack("!HH", 1, 1)
    if answer_ip is None:
        return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q
    a = struct.pack("!HHHIH", 0xC00C, 1, 1, 300, 4) + ipaddress.IPv4Address(answer_ip).packed
    return struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0) + q + a


def make_pcap(f: dict) -> bytes:
    r = random.Random(SEED + "|pcap")
    sh, sm, ss = (int(x) for x in f["success"].split(":"))
    base = 1796428800 + sh * 3600 + sm * 60 + ss + 300 - 3 * 3600  # 2026-12-05 00:00 UTC; server time is MSK (UTC+3)
    pkts = []
    mac_s, mac_d = bytes.fromhex("02420a420028"), bytes.fromhex("02420a420001")

    def add(t, l3, rev=False):
        eth = (mac_d + mac_s if rev else mac_s + mac_d) + b"\x08\x00"
        pkts.append((t, eth + l3))
    ident = r.randint(1000, 60000)
    t = base
    # some background DNS/NTP noise
    for nm in ("ntp.lab.local", "repo.lab.local", "siem.lab.local"):
        q, qp = r.randint(1, 65000), r.randint(30000, 60000)
        add(t, _ip(SRV_IP, "10.66.0.2", 17, _udp(SRV_IP, "10.66.0.2", qp, 53, _dns_q(nm, q)), ident)); t += 0.01
        add(t, _ip("10.66.0.2", SRV_IP, 17, _udp("10.66.0.2", SRV_IP, 53, qp, _dns_q(nm, q, "10.66.0.9")), ident + 1), True); t += 1.3
        ident += 2
    # DNS lookup of the exfil domain
    q = r.randint(1, 65000); sp = r.randint(30000, 60000)
    add(t, _ip(SRV_IP, "10.66.0.2", 17, _udp(SRV_IP, "10.66.0.2", sp, 53, _dns_q(f["exfil_domain"], q)), ident)); t += 0.02
    add(t, _ip("10.66.0.2", SRV_IP, 17, _udp("10.66.0.2", SRV_IP, 53, sp, _dns_q(f["exfil_domain"], q, f["exfil_ip"])), ident + 1), True); t += 0.05
    # HTTP POST upload
    cp, s0, a0 = r.randint(40000, 60000), r.randint(1, 2**31), r.randint(1, 2**31)
    src, dst = SRV_IP, f["exfil_ip"]
    body = "id;fio;diagnosis\n" + "".join(f"{1000 + i};Пациент-{i:03d} (учебный);код-{r.randint(10, 99)}\n" for i in range(12))
    bodyb = body.encode()
    req = (f"POST /upload?name={f['exfil_file']} HTTP/1.1\r\nHost: {f['exfil_domain']}\r\nUser-Agent: curl/7.88.1\r\n"
           f"Content-Type: text/csv\r\nX-File-Name: {f['exfil_file']}\r\nContent-Length: {len(bodyb)}\r\n\r\n").encode() + bodyb
    add(t, _ip(src, dst, 6, _tcp(src, dst, cp, 80, s0, 0, 0x02), ident + 2)); t += 0.04
    add(t, _ip(dst, src, 6, _tcp(dst, src, 80, cp, a0, s0 + 1, 0x12), ident + 3), True); t += 0.0005
    add(t, _ip(src, dst, 6, _tcp(src, dst, cp, 80, s0 + 1, a0 + 1, 0x10), ident + 4)); t += 0.001
    add(t, _ip(src, dst, 6, _tcp(src, dst, cp, 80, s0 + 1, a0 + 1, 0x18, req), ident + 5)); t += 0.05
    resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
    add(t, _ip(dst, src, 6, _tcp(dst, src, 80, cp, a0 + 1, s0 + 1 + len(req), 0x18, resp), ident + 6), True); t += 0.001
    add(t, _ip(src, dst, 6, _tcp(src, dst, cp, 80, s0 + 1 + len(req), a0 + 1 + len(resp), 0x11), ident + 7)); t += 0.04
    add(t, _ip(dst, src, 6, _tcp(dst, src, 80, cp, a0 + 1 + len(resp), s0 + 2 + len(req), 0x11), ident + 8), True)
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for ts, data in pkts:
        out += struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(data), len(data)) + data
    return out


# =========================================================================== iptables-save evaluator
class FwError(Exception):
    pass


def parse_rules(text: str) -> dict:
    chains, policy, cur_table = {}, {}, None
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("*"):
            cur_table = line[1:]
            continue
        if line == "COMMIT":
            cur_table = None
            continue
        if cur_table != "filter":
            continue
        if line.startswith(":"):
            parts = line[1:].split()
            chains.setdefault(parts[0], [])
            policy[parts[0]] = parts[1] if len(parts) > 1 else "-"
            continue
        tok = line.split()
        if tok[0] == "-N":
            chains.setdefault(tok[1], []); continue
        if tok[0] != "-A" or len(tok) < 2:
            raise FwError(f"строка {n}: не понимаю «{line}»")
        rule, i, neg = {"line": n}, 2, False
        while i < len(tok):
            t = tok[i]
            if t == "!":
                neg = True; i += 1; continue
            val = tok[i + 1] if i + 1 < len(tok) else None
            if t in ("-s", "--source", "-d", "--destination"):
                try:
                    net = ipaddress.ip_network(val, strict=False)
                except Exception:
                    raise FwError(f"строка {n}: неверный адрес {val}")
                rule["src" if t in ("-s", "--source") else "dst"] = (net, neg); i += 2
            elif t in ("-p", "--protocol"):
                rule["proto"] = (val.lower(), neg); i += 2
            elif t in ("-i", "--in-interface"):
                rule["iface"] = (val, neg); i += 2
            elif t in ("--dport", "--destination-port", "--sport", "--source-port"):
                lo, _, hi = val.partition(":")
                try:
                    rng = (int(lo or 0), int(hi or lo or 65535))
                except ValueError:
                    raise FwError(f"строка {n}: неверный порт {val}")
                rule["dport" if "d" in t[2:4] else "sport"] = ([rng], neg); i += 2
            elif t in ("--dports", "--sports"):
                rngs = []
                for p in val.split(","):
                    lo, _, hi = p.partition(":")
                    rngs.append((int(lo), int(hi or lo)))
                rule["dport" if t == "--dports" else "sport"] = (rngs, neg); i += 2
            elif t in ("--state", "--ctstate"):
                rule["state"] = ({x.strip().upper() for x in val.split(",")}, neg); i += 2
            elif t == "-m":
                i += 2
            elif t in ("-j", "--jump"):
                rule["target"] = val; i += 2
            elif t in ("--reject-with", "--log-prefix", "--comment", "--icmp-type", "--limit", "--limit-burst"):
                i += 2
            else:
                raise FwError(f"строка {n}: неизвестный параметр {t}")
            neg = False
        if "target" not in rule:
            raise FwError(f"строка {n}: нет -j (действия)")
        chains.setdefault(tok[1], []).append(rule)
    if "INPUT" not in chains:
        raise FwError("нет цепочки INPUT в таблице *filter")
    return {"chains": chains, "policy": policy}


def _match(rule, pkt) -> bool:
    def chk(key, ok):
        if key not in rule:
            return True
        return ok(rule[key][0]) != rule[key][1]
    return (chk("src", lambda net: ipaddress.ip_address(pkt["src"]) in net)
            and chk("dst", lambda net: ipaddress.ip_address(pkt["dst"]) in net)
            and chk("proto", lambda p: p in ("all", pkt["proto"]))
            and chk("iface", lambda i: i == pkt["iface"] or (i.endswith("+") and pkt["iface"].startswith(i[:-1])))
            and chk("dport", lambda rs: any(a <= pkt["dport"] <= b for a, b in rs))
            and chk("sport", lambda rs: any(a <= pkt["sport"] <= b for a, b in rs))
            and chk("state", lambda st: pkt["state"] in st or ("RELATED" in st and False)))


def verdict(rs: dict, pkt: dict, chain: str = "INPUT", depth: int = 0) -> str:
    if depth > 8:
        return "DROP"
    for rule in rs["chains"].get(chain, []):
        if _match(rule, pkt):
            tgt = rule["target"]
            if tgt in ("ACCEPT", "DROP", "REJECT"):
                return "DROP" if tgt == "REJECT" else tgt
            if tgt == "RETURN":
                return "RETURN"
            if tgt == "LOG":
                continue
            if tgt in rs["chains"]:
                v = verdict(rs, pkt, tgt, depth + 1)
                if v != "RETURN":
                    return v
    if chain == "INPUT" or depth == 0:
        pol = rs["policy"].get(chain, "ACCEPT")
        return "DROP" if pol in ("DROP", "REJECT") else "ACCEPT"
    return "RETURN"


def P(src, dport, proto="tcp", state="NEW", iface="eth0", sport=50000):
    return {"src": src, "dst": SRV_IP, "dport": dport, "sport": sport, "proto": proto, "state": state, "iface": iface}


# =========================================================================== checks
def _read(p: Path) -> str:
    try:
        return p.read_text(errors="replace")
    except Exception:
        return ""


def _cfg(text: str, key: str) -> str | None:
    val = None
    for line in text.splitlines():
        s = line.split("#", 1)[0].strip()
        if s.split(None, 1)[:1] == [key] or s.lower().split(None, 1)[:1] == [key.lower()]:
            parts = s.split(None, 1)
            if len(parts) == 2 and val is None:      # sshd: first value wins
                val = parts[1].strip()
    return val


def _mode(p: Path) -> int | None:
    try:
        return p.stat().st_mode & 0o777
    except Exception:
        return None


def check_A(f) -> list:
    out = []
    sc = _read(SRV / "etc/ssh/sshd_config")
    v = (_cfg(sc, "PermitRootLogin") or "yes").lower()
    out.append(("A1", "Вход root по SSH запрещён (sshd_config)", "M", 2, v == "no", f"PermitRootLogin сейчас: {v}"))
    v = (_cfg(sc, "PasswordAuthentication") or "yes").lower()
    out.append(("A2", "Вход по паролю по SSH отключён", "M", 2, v == "no", f"PasswordAuthentication сейчас: {v}"))
    ak = SRV / "home/admin/.ssh/authorized_keys"
    has = f["admin_key"].split()[1] in _read(ak)
    m_dir, m_ak = _mode(SRV / "home/admin/.ssh"), _mode(ak)
    ok = has and m_dir is not None and m_dir & 0o077 == 0 and m_ak is not None and m_ak & 0o022 == 0
    out.append(("A3", "Ключ администратора установлен, права .ssh 700 и authorized_keys 600", "M", 3, ok,
                ("ключ не найден в authorized_keys" if not has else f"права: .ssh={oct(m_dir or 0)[2:]}, authorized_keys={oct(m_ak or 0)[2:]}")))
    try:
        rs = parse_rules(_read(SRV / "etc/iptables/rules.v4"))
        err = None
    except FwError as e:
        rs, err = None, str(e)
    ext = "198.51.100.200"

    def grp(tests):
        if not rs:
            return False, err
        bad = [d for d, pk, want in tests if verdict(rs, pk) != want]
        return not bad, ("не выполнено: " + "; ".join(bad)) if bad else "OK"
    for cid, title, pts, tests in [
        ("A4", "Файрвол: по умолчанию всё входящее запрещено, ответный трафик разрешён", 2,
         [("внешний → 8080 должен быть закрыт", P(ext, 8080), "DROP"), ("внешний → 3389 закрыт", P(ext, 3389), "DROP"),
          ("ответы на исходящие соединения (ESTABLISHED) должны проходить", P(ext, 41000, state="ESTABLISHED", sport=443), "ACCEPT")]),
        ("A5", "Файрвол: сайт доступен всем по 80 и 443", 2,
         [("внешний → 80", P(ext, 80), "ACCEPT"), ("внешний → 443", P(ext, 443), "ACCEPT"),
          ("остальные порты при этом закрыты (внешний → 8443)", P(ext, 8443), "DROP")]),
        ("A6", f"Файрвол: SSH только из сети управления {MGMT_NET}", 3,
         [("10.66.0.5 → 22 должен проходить", P("10.66.0.5", 22), "ACCEPT"), ("внешний → 22 закрыт", P(ext, 22), "DROP"),
          ("10.66.1.7 → 22 закрыт (не сеть управления)", P("10.66.1.7", 22), "DROP")]),
        ("A7", "Файрвол: PostgreSQL недоступна снаружи, loopback разрешён", 2,
         [("внешний → 5432 закрыт", P(ext, 5432), "DROP"), ("10.66.0.20 → 5432 закрыт", P("10.66.0.20", 5432), "DROP"),
          ("127.0.0.1 → 5432 через lo разрешён", {**P("127.0.0.1", 5432, iface="lo"), "dst": "127.0.0.1"}, "ACCEPT")]),
    ]:
        ok, det = grp(tests)
        out.append((cid, title, "M", pts, ok, det))
    sud = "\n".join(_read(p) for p in sorted((SRV / "etc/sudoers.d").glob("*")) if p.is_file())
    bad = [l for l in sud.splitlines() if l.strip().startswith("intern") and "NOPASSWD" in l and "ALL" in l]
    out.append(("A8", "У стажёра intern нет sudo без пароля на всё", "M", 2, not bad, "строка всё ещё есть" if bad else "OK"))
    en = {l.strip() for l in _read(SRV / "etc/services.enabled").splitlines() if l.strip() and not l.startswith("#")}
    need = {"sshd", "nginx", "postgresql", "cron", "rsyslog"}
    ok = not ({"telnet", "vsftpd"} & en) and need <= en
    out.append(("A9", "Отключены telnet и vsftpd, нужные службы оставлены", "M", 2, ok,
                f"включены: {', '.join(sorted(en))}" if not ok else "OK"))
    ms, mb = _mode(SRV / "etc/shadow"), _mode(SRV / "opt/scripts/backup.sh")
    ok = ms is not None and ms & 0o037 == 0 and mb is not None and mb & 0o022 == 0
    out.append(("A10", "Права: shadow не читается всеми (640/600), backup.sh не доступен на запись всем", "M", 2, ok,
                f"shadow={oct(ms or 0)[2:]}, backup.sh={oct(mb or 0)[2:]}"))
    ld = _read(SRV / "etc/login.defs")
    try:
        mx, mn = int(_cfg(ld, "PASS_MAX_DAYS") or 99999), int(_cfg(ld, "PASS_MIN_LEN") or 0)
    except ValueError:
        mx, mn = 99999, 0
    out.append(("A11", "Парольная политика: срок ≤ 90 дней, длина ≥ 12", "M", 1, mx <= 90 and mn >= 12, f"PASS_MAX_DAYS={mx}, PASS_MIN_LEN={mn}"))
    ok, det = _backup_ok()
    out.append(("A12", "Резервная копия сайта (tar.gz в backups/) и файл контрольной суммы SHA-256", "M", 2, ok, det))
    return out


def _backup_ok():
    bd = SRV / "backups"
    arcs = sorted(bd.glob("*.tar.gz")) + sorted(bd.glob("*.tgz"))
    if not arcs:
        return False, "в backups/ нет архива .tar.gz"
    sums = "\n".join(_read(p) for p in bd.glob("*.sha256")) + "\n".join(_read(p) for p in bd.glob("SHA256SUMS*"))
    for a in arcs:
        try:
            with tarfile.open(a) as t:
                names = t.getnames()
        except Exception:
            continue
        if not any(n.endswith("index.html") for n in names):
            continue
        h = hashlib.sha256(a.read_bytes()).hexdigest()
        if h in sums:
            return True, f"{a.name}: архив цел, сумма совпадает"
        return False, f"{a.name}: нет файла .sha256 с верной суммой"
    return False, "архив не содержит var/www/html/index.html"


B_TASKS = [("B1", "Уязвимость поиска услуг (флаг из скрытой таблицы)", 4, "A1"),
           ("B2", "Доступ к чужим картам пациентов", 4, "A2"),
           ("B3", "Чтение файлов за пределами разрешённой папки", 3, "A3"),
           ("B4", "Обход проверки прав администратора", 3, "A4"),
           ("B5", "Данные, спрятанные в медицинском снимке", 3, "A5"),
           ("B6", "Оставленная в открытом доступе копия базы", 3, "A6")]
B_HINTS = {"B1": "Посмотрите, как сайт реагирует на кавычку в строке поиска (/api/search?q=).",
           "B2": "Карта пациента открывается по номеру. Проверяется ли, чья она?",
           "B3": "Параметр file у /download — что будет, если указать путь не из public?",
           "B4": "Откуда страница /admin узнаёт вашу роль? Посмотрите куки.",
           "B5": "Файлы PNG содержат текстовые блоки. Попробуйте strings.",
           "B6": "Начните с /robots.txt — что владелец сайта просит не индексировать?"}

C_TASKS = [("C1", "IP-адрес, с которого подобрали пароль", "attacker_ip"),
           ("C2", "Сколько было неудачных попыток входа с этого адреса", "fails"),
           ("C3", "Какая учётная запись скомпрометирована", "user"),
           ("C4", "Время первого успешного входа злоумышленника (ЧЧ:ММ:СС)", "success"),
           ("C5", "Полный путь файла, через который злоумышленник закрепился", "cron_path"),
           ("C6", "SHA-256 вредоносного скрипта", "script_sha256"),
           ("C7", "Домен, на который выводились данные (по PCAP)", "exfil_domain"),
           ("C8", "Имя выгруженного файла (по PCAP)", "exfil_file")]
C_HINTS = {"C1": "grep 'Accepted password' auth.log", "C2": "grep -c с фильтром по IP и 'Failed password'",
           "C3": "Строка Accepted password …", "C4": "Та же строка, время в начале",
           "C5": "В auth.log есть запись crontab … REPLACE. Где хранятся crontab пользователей?",
           "C6": "Скрипт, который запускает cron. sha256sum …", "C7": "tcpdump -r capture.pcap -nn port 53",
           "C8": "tcpdump -r capture.pcap -A port 80 | grep -i name"}


def _norm(x) -> str:
    return str(x).strip().lower().rstrip(".").replace(" ", "")


def check_D(f, hosp: dict | None) -> list:
    out = []
    try:
        rs = parse_rules(_read(SRV / "etc/iptables/rules.v4"))
        ok = verdict(rs, P(f["attacker_ip"], 443)) == "DROP" and verdict(rs, P(f["attacker_ip"], 22)) == "DROP" \
            and verdict(rs, P("198.51.100.200", 443)) == "ACCEPT"
        det = "OK" if ok else "адрес злоумышленника не заблокирован (или закрыт сайт для всех)"
    except FwError as e:
        ok, det = False, str(e)
    out.append(("D1", "IP злоумышленника заблокирован, сайт для остальных работает", "M", 3, ok, det))
    cron = _read(SRV / f["cron_path"].lstrip("/"))
    ok = "u.sh" not in cron and "/opt/scripts/backup.sh" in cron
    out.append(("D2", "Закрепление удалено, легитимное задание резервного копирования сохранено", "M", 3, ok,
                "OK" if ok else ("вредоносная строка на месте" if "u.sh" in cron else "удалено и легитимное задание backup.sh")))
    sh = {l.split(":")[0]: l.split(":") for l in _read(SRV / "etc/shadow").splitlines() if ":" in l}
    d = sh.get("deploy")
    ok = bool(d and len(d) > 1 and d[1][:1] in ("!", "*"))
    out.append(("D3", "Скомпрометированная учётка заблокирована (shadow)", "M", 2, ok, "OK" if ok else "хеш deploy не заблокирован (! в начале)"))
    ok = not (SRV / "tmp/.cache/u.sh").exists()
    q = [p for p in (SRV / "quarantine").glob("*") if p.is_file() and hashlib.sha256(p.read_bytes()).hexdigest() == f["script_sha256"]] \
        if (SRV / "quarantine").exists() else []
    out.append(("D4", "Вредоносный скрипт убран из /tmp и сохранён в quarantine/ для экспертизы", "M", 2, ok and bool(q),
                "OK" if ok and q else ("скрипт всё ещё в /tmp/.cache" if not ok else "в quarantine/ нет копии с тем же SHA-256")))
    if hosp is None:
        out.append(("D5", "Уязвимости сайта больницы закрыты (проверка повторной атакой)", "M", 10, False,
                    "мишень недоступна — проверка невозможна"))
    else:
        done = [t for t in hosp.get("tasks", []) if t.get("done")]
        pts = round(10 * len(done) / max(1, len(hosp.get("tasks", []))), 1)
        out.append(("D5", f"Уязвимости сайта больницы закрыты (повторная атака): {len(done)}/{len(hosp.get('tasks', []))}",
                    "M", 10, pts, ", ".join(t["title"] for t in hosp.get("tasks", []) if not t.get("done")) or "OK"))
    return out


E_SECTIONS = [("summary", "Краткое резюме"), ("timeline", "Хронология"), ("assets", "Затронутые системы и данные"),
              ("ioc", "Индикаторы компрометации"), ("actions", "Принятые меры"), ("recs", "Рекомендации")]


def check_E(f, rep: dict) -> list:
    out = []
    filled = [k for k, _ in E_SECTIONS if len(str(rep.get(k, "")).strip()) >= 40]
    out.append(("E1", "Структура: все 6 разделов заполнены по существу (≥ 40 символов)", "J", 6, round(len(filled), 1),
                f"заполнено {len(filled)}/6"))
    text = " ".join(str(v) for v in rep.values()).lower()
    facts_need = {"IP злоумышленника": f["attacker_ip"], "учётка": f["user"], "домен вывода": f["exfil_domain"],
                  "выгруженный файл": f["exfil_file"], "время входа": f["success"][:5], "механизм закрепления (cron)": "cron"}
    have = [k for k, v in facts_need.items() if v.lower() in text]
    out.append(("E2", "Факты подтверждены и указаны точно", "J", 6, len(have),
                "нет: " + ", ".join(k for k in facts_need if k not in have) if len(have) < 6 else "OK"))
    recs = str(rep.get("recs", "")).lower()
    groups = [["ключ", "key"], ["fail2ban", "попыток", "блокировк", "rate"], ["исходящ", "egress"], ["siem", "мониторинг", "журнал"],
              ["mfa", "двухфактор", "2fa"], ["обновл", "патч", "update"], ["парол", "password"]]
    n = sum(1 for g in groups if any(w in recs for w in g))
    out.append(("E3", "Рекомендации конкретны и устраняют корневые причины (≥ 3 направления)", "J", 3, min(3, n),
                f"направлений: {n}"))
    return out


# =========================================================================== state
def _load() -> dict | None:
    try:
        return json.loads(STATE.read_text())
    except Exception:
        return None


def _save(s: dict):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    t = STATE.with_suffix(".tmp"); t.write_text(json.dumps(s, ensure_ascii=False)); t.replace(STATE)


def _hist() -> list:
    try:
        return json.loads(HISTORY.read_text())
    except Exception:
        return []


async def _hospital_defense() -> dict | None:
    try:
        async with httpx.AsyncClient(timeout=25) as c:
            r = await c.get(HOSPITAL + "/ws/score")
            mods = r.json()["modules"]
        blue = next(m for m in mods if m["id"] == "B")
        return {"tasks": [{"title": t["title"], "done": t["done"]} for t in blue["tasks"]]}
    except Exception:
        return None


def _row(c):
    cid, title, kind, mx, ok, det = c
    pts = float(mx if ok is True else (0 if ok is False else ok))
    return {"id": cid, "title": title, "type": kind, "max": mx, "points": round(pts, 1), "done": pts >= mx, "detail": det}


async def scoreboard(s: dict) -> dict:
    f = facts()
    hosp = await _hospital_defense()
    mods = []
    a = [_row(c) for c in check_A(f)]
    b = []
    for bid, title, pts, _ in B_TASKS:
        got = pts * (0.5 if bid in s["hints"] else 1) if s["flags"].get(bid) else 0
        b.append({"id": bid, "title": title, "type": "M", "max": pts, "points": got, "done": bool(s["flags"].get(bid)),
                  "detail": ("сдано" + (" (подсказка −50%)" if bid in s["hints"] else "")) if s["flags"].get(bid) else "не сдано"})
    c = []
    for cid, title, key in C_TASKS:
        ok = s["answers"].get(cid) is not None and _norm(s["answers"][cid]) == _norm(f[key])
        got = 2.5 * (0.5 if cid in s["hints"] else 1) if ok else 0
        c.append({"id": cid, "title": title, "type": "M", "max": 2.5, "points": got, "done": ok,
                  "detail": ("верно" if ok else ("неверно" if s["answers"].get(cid) else "нет ответа")) + (" (подсказка −50%)" if cid in s["hints"] and ok else "")})
    d = [_row(x) for x in check_D(f, hosp)]
    e = [_row(x) for x in check_E(f, s["report"])]
    for mid, name, rows in [("A", "Администрирование и защита сервера", a), ("B", "Аудит защищённости веб-приложения", b),
                            ("C", "Расследование инцидента", c), ("D", "Реагирование и восстановление", d), ("E", "Отчёт", e)]:
        mods.append({"id": mid, "name": name, "max": sum(r["max"] for r in rows), "points": round(sum(r["points"] for r in rows), 1), "criteria": rows})
    total = round(sum(m["points"] for m in mods), 1)
    el = (s.get("finished") or time.time()) - s["started"]
    return {"total": total, "max": sum(m["max"] for m in mods), "modules": mods, "elapsed_sec": int(el),
            "duration_min": DURATION_MIN, "finished": bool(s.get("finished")), "hospital_online": hosp is not None}


# =========================================================================== API
def _need():
    s = _load()
    if not s:
        raise LookupError
    return s


def _new_state():
    return {"started": time.time(), "finished": None, "flags": {}, "answers": {}, "hints": [], "report": {}, "final": None}


@router.post("/start")
async def start():
    with _lock:
        build_stand(ROOT, facts())
        (ROOT / "ЗАДАНИЕ.md").write_text(_task_md())
        s = _new_state(); _save(s)
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            await c.post(HOSPITAL + "/ws/reset")
            if OPS_TOKEN:   # every attempt starts from a vulnerable target (a previous match may have hardened it)
                cur = (await c.get(HOSPITAL + "/ops/hardening", headers={"X-Ops-Token": OPS_TOKEN})).json().get("hardening", {})
                await c.put(HOSPITAL + "/ops/hardening", headers={"X-Ops-Token": OPS_TOKEN}, json={k: False for k in cur})
    except Exception:
        pass
    return await state()


@router.get("/state")
async def state():
    s = _load()
    if not s:
        return {"active": False, "history": _hist()[-10:][::-1]}
    sb = s["final"] if s.get("finished") and s.get("final") else await scoreboard(s)
    return {"active": True, "score": sb, "answers": s["answers"], "flags": {k: True for k in s["flags"]}, "hints": s["hints"],
            "report": s["report"], "history": _hist()[-10:][::-1],
            "b_hints": {k: v for k, v in B_HINTS.items() if k in s["hints"]}, "c_hints": {k: v for k, v in C_HINTS.items() if k in s["hints"]}}


def _err(m, code=400):
    return JSONResponse({"error": m}, status_code=code)


@router.post("/flag")
async def flag(request: Request):
    b = await request.json()
    s = _load()
    if not s or s.get("finished"):
        return _err("Чемпионат не идёт")
    bid = str(b.get("task", "")).upper()
    task = next((t for t in B_TASKS if t[0] == bid), None)
    if not task:
        return _err("Нет такого задания")
    try:
        async with httpx.AsyncClient(timeout=10) as c:
            r = (await c.post(HOSPITAL + "/ws/submit", json={"task": task[3], "answer": str(b.get("answer", "")).strip()})).json()
    except Exception:
        return _err("Мишень (сайт больницы) недоступна", 503)
    if r.get("correct"):
        s["flags"][bid] = True; _save(s)
    return {"correct": bool(r.get("correct")), "message": "Флаг принят." if r.get("correct") else "Флаг неверный."}


@router.post("/answer")
async def answer(request: Request):
    b = await request.json()
    s = _load()
    if not s or s.get("finished"):
        return _err("Чемпионат не идёт")
    cid = str(b.get("task", "")).upper()
    if cid not in {t[0] for t in C_TASKS}:
        return _err("Нет такого вопроса")
    s["answers"][cid] = str(b.get("answer", ""))[:200]
    _save(s)
    return {"saved": True}


@router.post("/hint")
async def hint(request: Request):
    b = await request.json()
    s = _load()
    if not s or s.get("finished"):
        return _err("Чемпионат не идёт")
    tid = str(b.get("task", "")).upper()
    h = B_HINTS.get(tid) or C_HINTS.get(tid)
    if not h:
        return _err("Для этого критерия подсказок нет")
    if tid not in s["hints"]:
        s["hints"].append(tid); _save(s)
    return {"hint": h}


@router.post("/report")
async def report(request: Request):
    b = await request.json()
    s = _load()
    if not s or s.get("finished"):
        return _err("Чемпионат не идёт")
    s["report"] = {k: str(b.get(k, ""))[:6000] for k, _ in E_SECTIONS}
    _save(s)
    return {"saved": True}


@router.post("/finish")
async def finish():
    s = _load()
    if not s or s.get("finished"):
        return _err("Чемпионат не идёт")
    s["finished"] = time.time()
    s["final"] = await scoreboard(s)
    _save(s)
    h = _hist(); h.append({"t": time.time(), "total": s["final"]["total"], "elapsed_min": round(s["final"]["elapsed_sec"] / 60),
                          "by_module": {m["id"]: m["points"] for m in s["final"]["modules"]}})
    HISTORY.write_text(json.dumps(h[-100:], ensure_ascii=False))
    return await state()


# ------------------------------------------------------------------ kit (for a laptop) and upload
TASK_MD = """# CYBERLAB X · Чемпионат «Кибербезопасность» — конкурсное задание

**Легенда.** Вы — специалист по ИБ городской больницы №7 (учебная организация). Ночью 5 декабря 2026 года
веб-сервер **srv-web01** ({srv}) был скомпрометирован. Вам нужно защитить сервер, провести аудит сайта,
расследовать инцидент, устранить последствия и подготовить отчёт.

**Время:** {dur} минут на все модули. **Максимум:** 100 баллов.
**Правило:** все действия — только внутри учебного стенда. Внешние адреса и домены в материалах — учебные (.example, RFC 5737).

## Сеть

| Узел | Адрес | Назначение |
|---|---|---|
| srv-web01 | {srv} | веб-сервер (nginx + PostgreSQL), каталог `srv-web01/` |
| hospital | http://hospital:8070 | сайт больницы для модуля B (в браузере: http://localhost:8070) |
| Сеть управления | {mgmt} | рабочие места администраторов (ws-admin 10.66.0.5) |
| DNS | 10.66.0.2 | внутренний DNS |

## Модуль A — Администрирование и защита сервера (25)
Работайте в каталоге `srv-web01/` (это корень файловой системы сервера).
- A1–A2. SSH: запретить вход root и вход по паролю (`etc/ssh/sshd_config`).
- A3. Установить ключ `keys/admin_ed25519.pub` администратору `admin`; права каталога `.ssh` — 700, `authorized_keys` — 600.
- A4–A7. Файрвол `etc/iptables/rules.v4` (формат iptables-save): по умолчанию запрещать входящее, пропускать ответный трафик,
  сайт 80/443 — всем, SSH — только из {mgmt}, PostgreSQL 5432 — только локально (lo).
  *Проверяется поведение правил на тестовых пакетах, а не текст.*
- A8. Убрать у стажёра `intern` sudo без пароля (`etc/sudoers.d/`).
- A9. Отключить telnet и vsftpd (`etc/services.enabled`), остальные службы оставить.
- A10. Права: `etc/shadow` — 640 или 600; `opt/scripts/backup.sh` — без записи для группы и всех.
- A11. Парольная политика (`etc/login.defs`): PASS_MAX_DAYS ≤ 90, PASS_MIN_LEN ≥ 12.
- A12. Сделать резервную копию `var/www/html` в `backups/*.tar.gz` и рядом файл `*.sha256` (вывод sha256sum).

## Модуль B — Аудит защищённости веб-приложения (20)
Проведите авторизованный аудит сайта hospital. Подтвердите каждую найденную проблему флагом `CLX{{…}}`.
B1 — 4, B2 — 4, B3–B6 — по 3 балла. Подсказка стоит 50 % баллов задания.

## Модуль C — Расследование инцидента (20)
Материалы — каталог `evidence/` (auth.log, access.log, capture.pcap) и сам `srv-web01/`. По 2,5 балла за ответ:
{c_list}

## Модуль D — Реагирование и восстановление (20)
- D1 (3). Заблокировать IP злоумышленника на файрволе, не закрыв сайт для остальных.
- D2 (3). Удалить закрепление, сохранив легитимное задание резервного копирования.
- D3 (2). Заблокировать скомпрометированную учётку в `etc/shadow` (знак `!` перед хешем).
- D4 (2). Переместить вредоносный скрипт из `/tmp` в `srv-web01/quarantine/` (для экспертизы, без изменений).
- D5 (10). Закрыть уязвимости сайта больницы, найденные в модуле B (проверяется повторной атакой).
  Конфигурация мишени меняется через консоль администратора `http://hospital:8070/ops/hardening`
  (GET — текущие настройки и список ключей, PUT — изменить), токен — `keys/hospital_ops.token`, см. `keys/README.txt`.

## Модуль E — Отчёт (15)
Разделы: краткое резюме, хронология, затронутые системы и данные, индикаторы компрометации, принятые меры, рекомендации.
E1 — структура (6), E2 — точность фактов (6), E3 — рекомендации по корневым причинам (3).
*На настоящем чемпионате модуль E оценивают эксперты; здесь — автоматическая проверка структуры и фактов.*

## Как сдать
- **В платформе:** http://localhost:8091/championship — терминал, ответы и ведомость там же.
- **С ноутбука:** выполните задания в этом комплекте, заполните `answers.json` и `report.md`, затем
  `tar czf submission.tar.gz srv-web01 answers.json report.md` и загрузите файл кнопкой «Сдать с ноутбука».
  Права файлов (A3, A10) сохраняются только при работе в Linux/WSL/macOS.
"""


def _task_md() -> str:
    return _loc(TASK_MD).format(srv=SRV_IP, mgmt=MGMT_NET, dur=DURATION_MIN,
                          c_list="\n".join(f"- {cid}. {t}" for cid, t, _ in C_TASKS))


MARKING = [("A", *x[:5]) for x in [("A1", "Вход root по SSH запрещён", "M", 2, ""), ("A2", "Вход по паролю отключён", "M", 2, ""),
                                   ("A3", "Ключ администратора и права .ssh", "M", 3, ""), ("A4", "Файрвол: запрет по умолчанию", "M", 2, ""),
                                   ("A5", "Файрвол: 80/443 для всех", "M", 2, ""), ("A6", "Файрвол: SSH из сети управления", "M", 3, ""),
                                   ("A7", "Файрвол: БД только локально", "M", 2, ""), ("A8", "sudo стажёра", "M", 2, ""),
                                   ("A9", "Лишние службы", "M", 2, ""), ("A10", "Права файлов", "M", 2, ""),
                                   ("A11", "Парольная политика", "M", 1, ""), ("A12", "Резервная копия + SHA-256", "M", 2, "")]]


def _marking_csv() -> str:
    rows = ["модуль;критерий;аспект;тип (M=измеримый, J=судейский);баллы"]
    rows += [f"A;{a};{b};{c};{d}" for _, a, b, c, d, _ in MARKING]
    rows += [f"B;{i};{t};M;{p}" for i, t, p, _ in B_TASKS]
    rows += [f"C;{i};{t};M;2.5" for i, t, _ in C_TASKS]
    rows += ["D;D1;Блокировка IP злоумышленника;M;3", "D;D2;Удаление закрепления;M;3", "D;D3;Блокировка учётки;M;2",
             "D;D4;Карантин скрипта;M;2", "D;D5;Устранение уязвимостей сайта;M;10",
             "E;E1;Структура отчёта;J;6", "E;E2;Точность фактов;J;6", "E;E3;Рекомендации;J;3"]
    return "\n".join(rows) + "\n"


NET_SVG = """<svg xmlns="http://www.w3.org/2000/svg" width="760" height="300" font-family="Arial" font-size="13">
<rect width="760" height="300" fill="#0d131c"/><text x="20" y="28" fill="#dbe5f0" font-size="16" font-weight="bold">Учебная сеть «Горбольница №7» (изолирована, без интернета)</text>
<rect x="20" y="60" width="720" height="210" rx="10" fill="none" stroke="#2c4a66" stroke-dasharray="6 4"/><text x="32" y="80" fill="#7d90a6">10.66.0.0/24 — лабораторная сеть</text>
<g fill="#121a26" stroke="#78c2ff"><rect x="50" y="110" width="160" height="60" rx="8"/><rect x="300" y="110" width="160" height="60" rx="8"/><rect x="550" y="110" width="160" height="60" rx="8"/>
<rect x="50" y="195" width="160" height="55" rx="8"/><rect x="300" y="195" width="160" height="55" rx="8"/></g>
<g fill="#dbe5f0"><text x="62" y="135" font-weight="bold">ws-admin</text><text x="62" y="155">10.66.0.5 (управление)</text>
<text x="312" y="135" font-weight="bold">srv-web01</text><text x="312" y="155">10.66.0.40 nginx+pgsql</text>
<text x="562" y="135" font-weight="bold">hospital</text><text x="562" y="155">http://hospital:8070</text>
<text x="62" y="220" font-weight="bold">DNS</text><text x="62" y="238">10.66.0.2</text>
<text x="312" y="220" font-weight="bold">Ваша рабочая станция</text><text x="312" y="238">терминал attacker</text></g>
<g stroke="#3ddc97"><line x1="210" y1="140" x2="300" y2="140"/><line x1="460" y1="140" x2="550" y2="140"/><line x1="380" y1="170" x2="380" y2="195"/></g>
</svg>"""


@router.get("/kit.zip")
def kit():
    import tempfile
    f = facts()
    with tempfile.TemporaryDirectory() as td:
        base = Path(td) / "cyberlab-championship"
        build_stand(base, f)
        (base / "ЗАДАНИЕ.md").write_text(_task_md())
        (base / "marking_scheme.csv").write_text("﻿" + _marking_csv())
        (base / "network.svg").write_text(_loc(NET_SVG))
        (base / "answers.json").write_text(json.dumps({cid: "" for cid, _, _ in C_TASKS}, ensure_ascii=False, indent=2) + "\n")
        (base / "report.md").write_text("".join(f"## {t}\n\n\n" for _, t in E_SECTIONS))
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for p in sorted(base.rglob("*")):
                arc = "cyberlab-championship/" + str(p.relative_to(base))
                zi = zipfile.ZipInfo(arc + ("/" if p.is_dir() else ""), date_time=(2026, 12, 5, 9, 0, 0))
                zi.external_attr = ((p.stat().st_mode & 0xFFFF) << 16) | (0x10 if p.is_dir() else 0)
                zi.compress_type = zipfile.ZIP_DEFLATED
                z.writestr(zi, b"" if p.is_dir() else p.read_bytes())
    return Response(buf.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="cyberlab-championship.zip"'})


@router.get("/network.svg")
def network_svg():
    return Response(_loc(NET_SVG), media_type="image/svg+xml")


@router.get("/task.md")
def task_md():
    return Response(_task_md(), media_type="text/markdown; charset=utf-8")


@router.post("/upload")
async def upload(request: Request):
    """Accept submission.tar.gz with srv-web01/, answers.json, report.md (from a laptop)."""
    s = _load()
    if not s or s.get("finished"):
        return _err("Сначала начните чемпионат")
    data = await request.body()
    if len(data) > 15 * 1024 * 1024:
        return _err("Файл больше 15 МБ")
    try:
        tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
        members = tf.getmembers()
    except Exception:
        return _err("Это не архив tar.gz")
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        ok_members, answers, rep = [], None, None
        for m in members:
            name = m.name.lstrip("./")
            parts = Path(name).parts
            if not parts or ".." in parts or m.issym() or m.islnk() or m.isdev():
                continue
            if parts[0] == "cyberlab-championship":
                parts = parts[1:]
                if not parts:
                    continue
            rel = "/".join(parts)
            if parts[0] == "srv-web01" and (m.isfile() or m.isdir()):
                m.name = rel; ok_members.append(m)
            elif rel == "answers.json" and m.isfile():
                answers = tf.extractfile(m).read(100000)
            elif rel == "report.md" and m.isfile():
                rep = tf.extractfile(m).read(200000).decode("utf-8", "replace")
        if ok_members:
            tf.extractall(td, members=ok_members, filter="tar")
            new = Path(td) / "srv-web01"
            if new.exists():
                if SRV.exists():
                    shutil.rmtree(SRV)
                shutil.copytree(new, SRV, symlinks=False)
    got = []
    if ok_members:
        got.append(f"сервер srv-web01 ({len(ok_members)} объектов)")
    if answers:
        try:
            a = json.loads(answers)
            for cid, _, _ in C_TASKS:
                if str(a.get(cid, "")).strip():
                    s["answers"][cid] = str(a[cid])[:200]
            got.append("ответы модуля C")
        except Exception:
            return _err("answers.json — неверный JSON")
    if rep:
        sec, cur = {}, None
        for line in rep.splitlines():
            if line.startswith("## "):
                title = line[3:].strip().lower()
                cur = next((k for k, t in E_SECTIONS if t.lower() == title), None)
                continue
            if cur:
                sec[cur] = sec.get(cur, "") + line + "\n"
        s["report"] = {k: sec.get(k, "").strip() for k, _ in E_SECTIONS}
        got.append("отчёт")
    _save(s)
    if not got:
        return _err("В архиве нет srv-web01/, answers.json или report.md")
    return {"ok": True, "message": "Принято: " + ", ".join(got) + "."}
