"""CYBER WAR ROOM — incident engine with a living virtual infrastructure.

The "company" is a set of hosts under ~/infra/<host>/ inside the isolated lab
container: each has a network state (net.conf), a process list (proc/), business
data (data/) and logs. The engine advances a scenario in real time:

  * the ransomware really encrypts the data files of a host it reaches and
    spreads along the network to hosts that are not isolated;
  * a stolen admin account lets the attacker come back and re-plant it
    until the account is disabled (the adversary reacts to the defender);
  * business services go down, which costs money every minute;
  * employees, SOC and the CEO write into the chat depending on what happens.

The player works ONLY in the real terminal (the `infra` command + ordinary
tools: cat, grep, sha256sum, tar …). Results are judged from the real state of
the files: is malware still running, is data byte-for-byte restored, which
services are reachable. A scenario has several endings, including a hidden one
for perfect work, and finishes with a post-incident debrief.

Everything is fictional and local: no real malware (the "encryption" is a XOR
of practice files), no network traffic, no external targets.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import random
import shutil
import stat
import tarfile
import threading
import time
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

HOME = Path(os.environ.get("TERM_WORKDIR", os.path.expanduser("~")))
INFRA = HOME / "infra"
STATE_DIR = HOME / ".warroom"
STATE_FILE = STATE_DIR / "state.json"
ACTIONS = STATE_DIR / "actions.log"

SPREAD = int(os.environ.get("WAR_SPREAD", "75"))          # s between spread steps
ATTACKER = int(os.environ.get("WAR_ATTACKER", "120"))     # s between attacker returns
TOTAL = int(os.environ.get("WAR_TOTAL", "1200"))          # scenario length (20 min)
RUB_PER_WEIGHT_MIN = 5000                                 # business loss per weight per minute

router = APIRouter(prefix="/warroom", tags=["warroom"])
_lock = threading.Lock()

MALWARE = "/tmp/.cache/kworker_upd"
STOLEN = "adm_ivanov"

# --------------------------------------------------------------------------- scenario: Midnight Ransomware
HOSTS = {
    "ws-buh-02": {"role": "Рабочая станция бухгалтера", "service": None, "weight": 0},
    "fs01": {"role": "Файловый сервер (общие документы)", "service": "Общие документы", "weight": 2},
    "db01": {"role": "СУБД: база пациентов", "service": "База пациентов", "weight": 3},
    "backup01": {"role": "Сервер резервных копий (в сети)", "service": None, "weight": 0},
    "portal01": {"role": "Портал сотрудников", "service": "Портал сотрудников", "weight": 1},
    "mail01": {"role": "Почтовый сервер", "service": "Корпоративная почта", "weight": 1},
    "auth01": {"role": "Контроллер домена / авторизация", "service": "Авторизация", "weight": 2},
    "backup-offsite": {"role": "Офлайн-хранилище копий (вне сети)", "service": None, "weight": 0},
}
CHAIN = ["ws-buh-02", "fs01", "db01", "backup01", "portal01", "mail01"]   # spread order
CRITICAL = ["mail01", "portal01", "db01", "fs01", "auth01"]

DATA = {
    "ws-buh-02": {"черновик_отчёта.txt": "Квартальный отчёт, черновик.\n"},
    "fs01": {"договор_поставки_44.txt": "Договор №44 на поставку томографа. Сумма 18 400 000 ₽.\n",
             "график_смен_декабрь.txt": "01.12 Иванов / 02.12 Петрова / 03.12 Сидоров / 04.12 Иванов\n",
             "прайс_услуг.txt": "МРТ — 6500\nКТ — 4200\nУЗИ — 1800\nРентген — 900\n",
             "приказ_о_дежурствах.txt": "Приказ №311 о ночных дежурствах в декабре.\n"},
    "db01": {"patients.csv": "id,fio,birth,diagnosis\n1,Иванов И.И.,1961-03-02,I10\n2,Петрова А.С.,1988-11-20,J45\n"
                             "3,Сидоров П.П.,1975-07-14,E11\n4,Кузнецова Е.В.,1993-01-30,K29\n",
             "appointments.csv": "id,patient,doctor,time\n101,1,Смирнов,2026-12-08 09:00\n102,3,Орлова,2026-12-08 10:30\n"},
    "backup01": {},
    "portal01": {"index.html": "<h1>Портал сотрудников МедТехСервис</h1>\n", "news.json": '[{"t":"Корпоратив 27.12"}]\n'},
    "mail01": {"mailboxes.db": "buh: 1243 писем\nceo: 5521 писем\nreg: 880 писем\n"},
    "auth01": {}, "backup-offsite": {},
}
# Yesterday's state of fs01 (what the offline copy holds): one edit from today is lost (RPO = 1 day).
FS01_YESTERDAY = dict(DATA["fs01"], **{"график_смен_декабрь.txt": "01.12 Иванов / 02.12 Петрова / 03.12 Сидоров\n"})

EMPLOYEE_ON_DOWN = {
    "fs01": ("Бухгалтерия · Марина", "Все документы в общей папке стали .locked!!! Там договор на 18 миллионов!"),
    "db01": ("Регистратура · Ольга", "Карточки пациентов не открываются, у нас очередь 20 человек!"),
    "portal01": ("Отдел кадров · Ирина", "Портал не грузится, не могу оформить больничные."),
    "mail01": ("Секретарь · Анна", "Почта не работает! Директор ждёт письмо от министерства."),
    "auth01": ("IT Support", "Никто не может войти в систему — авторизация недоступна!"),
}


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _xor(b: bytes) -> bytes:
    return bytes(x ^ 0x5A for x in b)


def _now() -> float:
    return time.time()


def _tar_bytes(files: dict) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, text in files.items():
            data = text.encode()
            ti = tarfile.TarInfo("data/" + name); ti.size = len(data); ti.mtime = int(_now())
            t.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


# --------------------------------------------------------------------------- infra on disk
def _h(host: str) -> Path:
    return INFRA / host


def _isolated(host: str) -> bool:
    try:
        return "isolated=yes" in (_h(host) / "net.conf").read_text()
    except Exception:
        return False


def _malware(host: str) -> bool:
    d = _h(host) / "proc"
    if not d.exists():
        return False
    return any(MALWARE in p.read_text(errors="replace") for p in d.iterdir() if p.is_file())


def _account_enabled() -> bool:
    try:
        for line in (_h("auth01") / "users.conf").read_text().splitlines():
            parts = line.strip().split(":")
            if parts and parts[0] == STOLEN:
                return len(parts) > 1 and parts[1] == "enabled"
    except Exception:
        pass
    return False


def _data_ok(s: dict, host: str) -> bool:
    exp = s["expected"].get(host)
    if not exp:
        return True
    d = _h(host) / "data"
    if not d.exists() or list(d.glob("*.locked")):
        return False
    for name, h in exp.items():
        p = d / name
        if not p.exists() or _sha(p.read_bytes()) != h:
            return False
    return True


def _encrypt(host: str) -> int:
    d = _h(host) / ("archives" if host == "backup01" else "data")
    n = 0
    if not d.exists():
        return 0
    for p in list(d.iterdir()):
        if p.is_file() and not p.name.endswith(".locked") and not p.name.startswith("!!!"):
            (p.parent / (p.name + ".locked")).write_bytes(_xor(p.read_bytes()))
            p.unlink(); n += 1
    (d / "!!!_КАК_ВЕРНУТЬ_ФАЙЛЫ.txt").write_text(
        "Ваша сеть зашифрована группой ShadowByte. Для получения ключа заплатите 4 BTC.\n"
        "Не пытайтесь восстановить файлы сами — вы их уничтожите.\n")
    return n


def _plant(host: str) -> None:
    pid = random.randint(3000, 9999)
    (_h(host) / "proc").mkdir(parents=True, exist_ok=True)
    (_h(host) / "proc" / str(pid)).write_text(f"{pid}\tSYSTEM\t97.5\t{MALWARE} --encrypt --spread smb\n")


def _build_infra(s: dict) -> None:
    shutil.rmtree(INFRA, ignore_errors=True)
    rnd = random.Random(42)
    normal = {
        "ws-buh-02": ["explorer.exe", "1c_enterprise.exe", "outlook.exe"],
        "fs01": ["smbd", "nmbd", "sshd"], "db01": ["postgres: checkpointer", "postgres: writer", "sshd"],
        "backup01": ["bacula-fd", "sshd"], "portal01": ["nginx: worker", "gunicorn", "sshd"],
        "mail01": ["postfix/master", "dovecot", "sshd"], "auth01": ["samba-ad-dc", "krb5kdc", "sshd"],
        "backup-offsite": [],
    }
    for host, meta in HOSTS.items():
        h = _h(host)
        for sub in ("proc", "data", "logs"):
            (h / sub).mkdir(parents=True, exist_ok=True)
        (h / "role.txt").write_text(meta["role"] + "\n")
        (h / "net.conf").write_text("isolated=no\n" if host != "backup-offsite" else "isolated=yes  # офлайн, всегда вне сети\n")
        for name in normal[host]:
            pid = rnd.randint(100, 2900)
            (h / "proc" / str(pid)).write_text(f"{pid}\troot\t{rnd.uniform(0, 3):.1f}\t/usr/sbin/{name}\n")
        for name, text in DATA[host].items():
            (h / "data" / name).write_text(text)
    s["expected"] = {h: {n: _sha(t.encode()) for n, t in DATA[h].items()} for h in ("fs01", "db01", "portal01", "mail01")}
    s["expected"]["fs01"] = {n: _sha(t.encode()) for n, t in FS01_YESTERDAY.items()}

    # backups: nightly copy of fs01 is CORRUPTED (truncated), offsite copies are good
    arc = _h("backup01") / "archives"; arc.mkdir()
    good_fs_today = _tar_bytes(DATA["fs01"])
    # damage the deflate stream right after the gzip header: tar extracts nothing and fails
    bad = good_fs_today[:12] + bytes(rnd.getrandbits(8) for _ in range(64)) + good_fs_today[76:]
    db_tar = _tar_bytes(DATA["db01"])
    (arc / "fs01-2026-12-08.tar.gz").write_bytes(bad)
    (arc / "db01-2026-12-08.tar.gz").write_bytes(db_tar)
    (arc / "SHA256SUMS").write_text(f"{_sha(good_fs_today)}  fs01-2026-12-08.tar.gz\n{_sha(db_tar)}  db01-2026-12-08.tar.gz\n")
    off = _h("backup-offsite") / "archives"; off.mkdir()
    fs_y = _tar_bytes(FS01_YESTERDAY)
    for name, b in (("fs01-2026-12-07.tar.gz", fs_y), ("db01-2026-12-07.tar.gz", db_tar)):
        (off / name).write_bytes(b)
    (off / "SHA256SUMS").write_text(f"{_sha(fs_y)}  fs01-2026-12-07.tar.gz\n{_sha(db_tar)}  db01-2026-12-07.tar.gz\n")
    (_h("backup01") / "logs" / "bacula.log").write_text(
        "2026-12-08 01:00:02 Job fs01-nightly started\n"
        "2026-12-08 01:04:40 Job fs01-nightly WARNING: write error on volume, retrying…\n"
        "2026-12-08 01:04:41 Job fs01-nightly finished with status: OK\n"
        "2026-12-08 01:10:00 Job db01-nightly finished with status: OK\n")

    # evidence trail
    (_h("ws-buh-02") / "logs" / "inbox.eml").write_text(
        "From: Бухгалтерия поставщика <invoice@medsupply-docs.example>\nTo: buh@medtech.lab\n"
        "Date: Mon, 08 Dec 2026 03:02:11 +0300\nSubject: Счёт на оплату №5512 — срочно\n\n"
        "Добрый вечер! Во вложении счёт, оплатить до утра.\nВложение: Счет_5512.pdf.js (14 KB)\n")
    (_h("ws-buh-02") / "logs" / "security.log").write_text(
        "2026-12-08 03:09:40 process start: wscript.exe C:\\Users\\buh\\Downloads\\Счет_5512.pdf.js\n"
        "2026-12-08 03:10:05 network: download http://cdn-update.example/kworker_upd -> /tmp/.cache/kworker_upd\n"
        "2026-12-08 03:11:12 credential access: lsass memory read by kworker_upd (credentials of adm_ivanov cached)\n"
        "2026-12-08 03:12:30 logon: adm_ivanov (remote, from this host) -> auth01\n")
    (_h("auth01") / "users.conf").write_text(
        "# user:status:role\nadministrator:enabled:domain-admin\nadm_ivanov:enabled:domain-admin\n"
        "buh_marina:enabled:user\nreg_olga:enabled:user\nsvc_backup:enabled:service\n")
    (_h("auth01") / "logs" / "auth.log").write_text(
        "2026-12-07 18:40:02 logon ok adm_ivanov from it-pc-01 (workday)\n"
        "2026-12-08 03:12:30 logon ok adm_ivanov from ws-buh-02\n"
        "2026-12-08 03:13:05 adm_ivanov: remote exec on fs01 (psexec)\n"
        "2026-12-08 03:14:40 adm_ivanov: remote exec on db01 FAILED (access denied)\n"
        "2026-12-08 03:15:58 adm_ivanov: disable backup job notifications\n")
    (_h("fs01") / "logs" / "smb_audit.log").write_text(
        "2026-12-08 03:13:20 rename by adm_ivanov from ws-buh-02: договор_поставки_44.txt -> договор_поставки_44.txt.locked\n"
        "2026-12-08 03:13:21 rename by adm_ivanov from ws-buh-02: прайс_услуг.txt -> прайс_услуг.txt.locked\n")
    (INFRA / "README.txt").write_text(
        "Инфраструктура МедТехСервис (учебная). Каждый сервер — папка ~/infra/<хост>/:\n"
        "  role.txt  net.conf  proc/ (процессы)  data/ (данные)  logs/ (журналы)\n"
        "Управление: команда `infra` (infra help).\n"
        "Резервные копии: ~/infra/backup01/archives (в сети) и ~/infra/backup-offsite/archives (офлайн).\n"
        "Восстановление архива: tar xzf <архив> -C ~/infra/<хост>   (архивы содержат папку data/)\n")


INFRA_CLI = r'''#!/usr/bin/env python3
"""infra — консоль управления учебной инфраструктурой (War Room)."""
import os, sys, time
from pathlib import Path
HOME = Path(os.environ.get("HOME", "~")).expanduser(); INFRA = HOME / "infra"
LOG = HOME / ".warroom" / "actions.log"
def log(a):
    LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(LOG, "a") as f: f.write(f"{time.time():.0f}\t{a}\n")
def hosts(): return sorted(p.name for p in INFRA.iterdir() if p.is_dir()) if INFRA.exists() else []
def need(h):
    if h not in hosts(): sys.exit(f"нет такого хоста: {h}. Список: infra status")
def netc(h): return (INFRA/h/"net.conf").read_text().split()[0]
a = sys.argv[1:]
if not a or a[0] in ("help", "-h", "--help"):
    print("""infra status              — хосты, сеть, процессы, файлы
infra ps <хост>            — процессы хоста (pid, пользователь, %CPU, команда)
infra kill <хост> <pid>    — завершить процесс
infra isolate <хост>       — отключить хост от сети (сдерживание)
infra connect <хост>       — вернуть хост в сеть
infra users                — учётные записи домена (auth01)
infra disable <учётка>     — заблокировать учётную запись
infra enable <учётка>      — разблокировать учётную запись""")
elif a[0] == "status":
    print(f"{'ХОСТ':16}{'СЕТЬ':14}{'ПРОЦ.':>6}{'ФАЙЛОВ':>8}{'.locked':>9}  РОЛЬ")
    for h in hosts():
        d = INFRA/h/"data"; ar = INFRA/h/"archives"
        files = [p for x in (d, ar) if x.exists() for p in x.iterdir() if p.is_file()]
        locked = sum(p.name.endswith(".locked") for p in files)
        print(f"{h:16}{netc(h):14}{len(list((INFRA/h/'proc').iterdir())):>6}{len(files):>8}{locked:>9}  {(INFRA/h/'role.txt').read_text().strip()}")
elif a[0] == "ps" and len(a) == 2:
    need(a[1]); print("PID\tUSER\t%CPU\tCOMMAND")
    for p in sorted((INFRA/a[1]/"proc").iterdir(), key=lambda p: int(p.name)): print(p.read_text().rstrip())
elif a[0] == "kill" and len(a) == 3:
    need(a[1]); p = INFRA/a[1]/"proc"/a[2]
    if not p.exists(): sys.exit(f"нет процесса {a[2]} на {a[1]}")
    cmd = p.read_text().split("\t")[-1].strip(); p.unlink(); log(f"kill {a[1]} {a[2]} {cmd}")
    print(f"процесс {a[2]} ({cmd}) завершён на {a[1]}")
elif a[0] in ("isolate", "connect") and len(a) == 2:
    need(a[1])
    if a[1] == "backup-offsite": sys.exit("офлайн-хранилище всегда вне сети")
    (INFRA/a[1]/"net.conf").write_text("isolated=yes\n" if a[0] == "isolate" else "isolated=no\n")
    log(f"{a[0]} {a[1]}"); print(f"{a[1]}: {'ИЗОЛИРОВАН от сети' if a[0]=='isolate' else 'возвращён в сеть'}")
elif a[0] == "users":
    for l in (INFRA/"auth01"/"users.conf").read_text().splitlines():
        if not l.startswith("#"): print(l.replace(":", "\t"))
elif a[0] in ("disable", "enable") and len(a) == 2:
    f = INFRA/"auth01"/"users.conf"; out = []; found = False
    for l in f.read_text().splitlines():
        p = l.split(":")
        if p[0] == a[1] and not l.startswith("#"):
            p[1] = "disabled" if a[0] == "disable" else "enabled"; found = True
        out.append(":".join(p))
    if not found: sys.exit(f"нет учётной записи {a[1]}")
    f.write_text("\n".join(out) + "\n"); log(f"{a[0]} {a[1]}"); print(f"{a[1]}: {a[0]}d")
else:
    sys.exit("неизвестная команда. infra help")
'''


# --------------------------------------------------------------------------- state
def _load():
    try:
        return json.loads(STATE_FILE.read_text())
    except Exception:
        return None


def _save(s: dict) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp"); tmp.write_text(json.dumps(s, ensure_ascii=False)); tmp.replace(STATE_FILE)


def _msg(s: dict, who: str, text: str, kind: str = "chat") -> None:
    s["events"].append({"t": _now(), "who": who, "text": text, "kind": kind})


def _game_clock(s: dict, t: float | None = None) -> str:
    sec = int(((t or _now()) - s["started"])) + 3 * 3600 + 17 * 60
    return f"{sec // 3600 % 24:02d}:{sec // 60 % 60:02d}:{sec % 60:02d}"


def _service(s: dict, host: str) -> str:
    if _malware(host):
        return "COMPROMISED"
    if _isolated(host) and host != "backup-offsite":
        return "ISOLATED"
    if host == "auth01":
        return "WARNING" if _account_enabled() else "ONLINE"
    if host in s["expected"] and not _data_ok(s, host):
        return "DOWN"
    if host == "backup01" and list((_h(host) / "archives").glob("*.locked")):
        return "DOWN"
    return "ONLINE"


def _infect(s: dict, host: str, why: str) -> None:
    _plant(host)
    n = _encrypt(host)
    s["ever_infected"] = sorted(set(s["ever_infected"]) | {host})
    if host in ("portal01", "mail01", "backup01"):
        s["lost"] = sorted(set(s["lost"]) | {host})
    _msg(s, "SOC ALERT", f"EDR: шифровальщик активен на {host} ({why}), зашифровано файлов: {n}.", "alarm")
    if host == "backup01":
        _msg(s, "SOC ALERT", "Ночные резервные копии на backup01 зашифрованы! Остались только офлайн-копии.", "alarm")


def _tick(s: dict) -> None:
    if s.get("ending"):
        return
    now = _now()
    dt = max(0.0, now - s["last_tick"]); s["last_tick"] = now
    # business damage
    st = {h: _service(s, h) for h in CRITICAL}
    w = sum(HOSTS[h]["weight"] for h, v in st.items() if v not in ("ONLINE", "WARNING"))
    s["damage"] += w * RUB_PER_WEIGHT_MIN * dt / 60
    for h, v in st.items():
        down = v not in ("ONLINE", "WARNING")
        key = f"down_{h}"
        if down and not s["flags"].get(key) and h in EMPLOYEE_ON_DOWN:
            who, text = EMPLOYEE_ON_DOWN[h]; _msg(s, who, text)
        s["flags"][key] = down
        if down:
            s["downtime"][h] = s["downtime"].get(h, 0) + dt
    # spread
    if now >= s["next_spread"]:
        s["next_spread"] = now + SPREAD
        sources = [h for h in CHAIN if _malware(h) and not _isolated(h)]
        if sources:
            for t in CHAIN:
                if not _malware(t) and not _isolated(t):
                    _infect(s, t, f"распространение по SMB с {sources[0]}")
                    break
    # adversary comes back through the stolen account
    if now >= s["next_attack"]:
        s["next_attack"] = now + ATTACKER
        if _account_enabled() and not _isolated("auth01"):
            targets = [h for h in CHAIN if not _malware(h) and not _isolated(h)]
            if targets:
                s["returns"] += 1
                _msg(s, "SOC ALERT", f"Вход {STOLEN} → удалённый запуск на {targets[0]}. Противник вернулся!", "alarm")
                _infect(s, targets[0], f"запуск через учётку {STOLEN}")
    # CEO pressure
    el = now - s["started"]
    for mark, text in ((240, "Прошло 4 минуты. Где доклад? Сколько систем затронуто и когда всё заработает?"),
                       (TOTAL / 2, "Мне звонят из министерства. Нам нужна база пациентов к утру, любой ценой."),
                       (TOTAL - 120, "Две минуты до совещания. Мне нужен итог: что сделано, что потеряли.")):
        k = f"ceo_{int(mark)}"
        if el >= mark and not s["flags"].get(k):
            s["flags"][k] = True
            if not (mark == 240 and s.get("report")):
                _msg(s, "CEO · Виктор Павлович", text, "ceo")
    if el >= TOTAL:
        _finish(s, "time")


def _score(s: dict) -> dict:
    infected_now = [h for h in HOSTS if _malware(h)]
    contained = not infected_now
    acct = not _account_enabled()
    data = {h: _data_ok(s, h) for h in ("fs01", "db01")}
    online = [h for h in CRITICAL if _service(s, h) in ("ONLINE",)]
    rep = s.get("report") or {}
    rep_ok = {
        "host": rep.get("host", "").strip().lower() == "ws-buh-02",
        "account": rep.get("account", "").strip().lower() == STOLEN,
        "vector": rep.get("vector") == "phishing",
    }
    pts = {
        "Угроза устранена (нигде не работает шифровальщик)": 20 if contained else 0,
        f"Украденная учётка {STOLEN} заблокирована": 15 if acct else 0,
        "Документы fs01 восстановлены": 15 if data["fs01"] else 0,
        "База пациентов db01 цела/восстановлена": 15 if data["db01"] else 0,
        f"Сервисы в работе ({len(online)}/5)": 4 * len(online),
        f"Доклад директору ({sum(rep_ok.values())}/3 верно)": 5 * sum(rep_ok.values()),
    }
    score = sum(pts.values())
    score -= 5 * len(s["lost"])
    score = max(0, min(100, score))
    mistakes = []
    if s["returns"]:
        mistakes.append(f"Противник возвращался через {STOLEN} {s['returns']} раз(а) — учётку нужно было блокировать сразу.")
    if not acct:
        mistakes.append(f"Учётка {STOLEN} так и осталась активной — у противника всё ещё есть ключи от сети.")
    extra = [h for h in s["ever_infected"] if h not in ("ws-buh-02", "fs01")]
    if extra:
        mistakes.append("Шифровальщик успел распространиться на: " + ", ".join(extra) + ". Изоляция была нужна в первые минуты.")
    if s["lost"]:
        mistakes.append("Безвозвратно потеряны данные: " + ", ".join(s["lost"]) + " (резервных копий нет или они зашифрованы).")
    if not data["fs01"]:
        mistakes.append("Документы fs01 не восстановлены. Ночной архив был битым — сверять sha256sum и брать офлайн-копию.")
    if not data["db01"]:
        mistakes.append("База пациентов не восстановлена.")
    isolated_ok = [h for h in CRITICAL if _isolated(h) and not _malware(h)]
    if isolated_ok:
        mistakes.append("Остались изолированными чистые сервисы: " + ", ".join(isolated_ok) + " — после очистки их возвращают в сеть.")
    if infected_now:
        mistakes.append("Шифровальщик всё ещё работает на: " + ", ".join(infected_now) + ".")
    for k, ok in rep_ok.items():
        if not ok:
            mistakes.append({"host": "В докладе неверно указан «нулевой пациент» (с какого компьютера всё началось).",
                             "account": "В докладе неверно указана скомпрометированная учётная запись.",
                             "vector": "В докладе неверно указан способ проникновения."}[k])
    return {"score": score, "points": pts, "mistakes": mistakes, "contained": contained,
            "perfect_spread": set(s["ever_infected"]) <= {"ws-buh-02", "fs01"}}


def _finish(s: dict, why: str) -> None:
    if s.get("ending"):
        return
    if s.get("ransom"):
        r = _score(s); r["score"] = min(r["score"], 10)
        ending = {"id": "ransom", "title": "Провал: выкуп заплачен",
                  "text": "Ключ так и не пришёл, а через неделю база пациентов появилась на форуме ShadowByte. "
                          "Компания оплатила преступникам следующую атаку. Регулятор начал проверку."}
        r["mistakes"].insert(0, "Выкуп заплачен: гарантий нет, а деньги финансируют следующие атаки.")
    else:
        r = _score(s)
        if r["score"] == 100 and r["perfect_spread"] and s["returns"] == 0 and s["damage"] < 150000:
            ending = {"id": "hidden", "title": "★ Скрытая концовка: «Тихий герой»",
                      "text": "Утром сотрудники даже не заметили, что ночью шла атака. Директор узнал о ней из вашего "
                              "доклада. Вас пригласили возглавить SOC."}
        elif r["score"] >= 75:
            ending = {"id": "success", "title": "Полный успех",
                      "text": "Атака отбита, данные восстановлены, сервисы работают. Утренняя планёрка прошла спокойно."}
        elif r["score"] >= 40:
            ending = {"id": "partial", "title": "Частичное восстановление",
                      "text": "Компания работает, но с потерями. Регулятору придётся объяснять, почему часть данных пропала."}
        else:
            ending = {"id": "fail", "title": "Провал",
                      "text": "Утром больница перешла на бумажные карты. Пресса пишет об утечке. Вашу работу будут разбирать."}
    s["ending"] = {**ending, **r, "why": why, "damage": int(s["damage"]),
                   "duration": int(_now() - s["started"])}
    _msg(s, "SYSTEM", f"Инцидент завершён: {ending['title']}", "end")


def _actions() -> list:
    out = []
    try:
        for l in ACTIONS.read_text().splitlines():
            t, a = l.split("\t", 1); out.append({"t": float(t), "a": a})
    except Exception:
        pass
    return out


def _public(s: dict) -> dict:
    now = _now()
    hosts = [{"id": h, "role": m["role"], "service": m["service"], "status": _service(s, h)} for h, m in HOSTS.items()]
    return {"started": True, "clock": _game_clock(s), "left": max(0, int(s["started"] + TOTAL - now)),
            "damage": int(s["damage"]), "hosts": hosts,
            "events": [{**e, "clock": _game_clock(s, e["t"])} for e in s["events"][-60:]],
            "report": s.get("report"), "ending": s.get("ending"),
            "actions": [{"clock": _game_clock(s, x["t"]), "a": x["a"]} for x in _actions()][-80:]}


def _err(m, c=400):
    return JSONResponse({"error": m}, status_code=c)


# --------------------------------------------------------------------------- API
@router.post("/start")
def start():
    with _lock:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        try:
            ACTIONS.unlink()
        except FileNotFoundError:
            pass
        now = _now()
        s = {"started": now, "last_tick": now, "damage": 0.0, "events": [], "flags": {}, "downtime": {},
             "ever_infected": [], "lost": [], "returns": 0, "next_spread": now + SPREAD,
             "next_attack": now + ATTACKER, "report": None, "ransom": False, "ending": None, "expected": {}}
        _build_infra(s)
        b = HOME / "bin"; b.mkdir(exist_ok=True)
        (b / "infra").write_text(INFRA_CLI); os.chmod(b / "infra", 0o755)
        for h in ("ws-buh-02", "fs01"):
            _plant(h); _encrypt(h)
        s["ever_infected"] = ["fs01", "ws-buh-02"]
        _msg(s, "SOC ALERT", "Массовое переименование файлов в *.locked на fs01. Источник — ws-buh-02.", "alarm")
        _msg(s, "IT Support", "Бухгалтерия на ночной смене пишет: не открываются документы, на экране записка про биткоины.")
        _msg(s, "CEO · Виктор Павлович", "03:17, меня разбудили. Что происходит?! Доклад — как можно скорее. "
                                         "Компания не может остановиться.", "ceo")
        _msg(s, "SYSTEM", "Терминал: `infra help`, карта сети — ~/infra/README.txt. Таймер пошёл.", "info")
        _save(s)
        return _public(s)


@router.get("/state")
def state():
    with _lock:
        s = _load()
        if not s:
            return {"started": False}
        _tick(s); _save(s)
        return _public(s)


@router.post("/report")
async def report(request: Request):
    body = await request.json()
    with _lock:
        s = _load()
        if not s or s.get("ending"):
            return _err("Инцидент не активен", 409)
        s["report"] = {k: str(body.get(k, ""))[:80] for k in ("host", "account", "vector")}
        s["report"]["note"] = str(body.get("note", ""))[:2000]
        with open(ACTIONS, "a") as f:
            f.write(f"{_now():.0f}\tдоклад директору: {s['report']['host']} / {s['report']['account']} / {s['report']['vector']}\n")
        _msg(s, "CEO · Виктор Павлович", "Доклад получил. Держите меня в курсе и не останавливайтесь.", "ceo")
        _tick(s); _save(s)
        return _public(s)


@router.post("/ransom")
def ransom():
    with _lock:
        s = _load()
        if not s or s.get("ending"):
            return _err("Инцидент не активен", 409)
        s["ransom"] = True
        with open(ACTIONS, "a") as f:
            f.write(f"{_now():.0f}\tЗАПЛАЧЕН ВЫКУП 4 BTC\n")
        _msg(s, "ShadowByte", "Оплата получена. Ожидайте ключ.", "alarm")
        _finish(s, "ransom"); _save(s)
        return _public(s)


@router.post("/finish")
def finish():
    with _lock:
        s = _load()
        if not s:
            return _err("Инцидент не начат", 409)
        _tick(s); _finish(s, "player"); _save(s)
        return _public(s)
