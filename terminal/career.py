"""Career mode: you work in a company as a junior sysadmin / SOC analyst.

Tickets arrive in an inbox. Each one is a real task done in the real terminal
(this container) and graded by inspecting what the player actually produced —
no buttons that "solve" anything. Incidents (an attack by a fictional hacker
group) spawn at random moments with a real-time deadline; missing it costs
reputation. Salary, reputation, ranks, a small shop — and if reputation hits
zero you are fired (game over, start a new career).

All data is fictional and lives only inside the isolated lab. IP addresses in
attack logs come from documentation ranges (198.51.100.0/24, 203.0.113.0/24)
or the lab's private ranges. State is kept server-side in ~/.career/state.json.
"""
from __future__ import annotations

import json
import os
import random
import shutil
import tarfile
import threading
import time
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

HOME = Path(os.environ.get("TERM_WORKDIR", os.path.expanduser("~")))
WORK = HOME / "work"
STATE_FILE = HOME / ".career" / "state.json"
# Seconds between incidents, "min,max". Tests use "0,0".
_d = os.environ.get("CAREER_INCIDENT_DELAY", "90,240").split(",")
INC_MIN, INC_MAX = int(_d[0]), int(_d[-1])
INCIDENT_DEADLINE = int(os.environ.get("CAREER_INCIDENT_DEADLINE", "480"))   # 8 min
HINT_PRICE = 150
START_REP, START_MONEY = 50, 500
COMPANY = "МедТехСервис"
HACKERS = "ShadowByte"

router = APIRouter(prefix="/career", tags=["career"])
_lock = threading.Lock()

RANKS = [(0, "Стажёр"), (1500, "Младший администратор"), (4000, "Аналитик SOC"),
         (8000, "Старший аналитик"), (15000, "Руководитель ИБ (CISO)")]
SHOP = {
    "course": {"title": "Курсы повышения квалификации", "price": 1500, "rep": 10,
               "desc": "+10 к репутации: руководство ценит обучение."},
    "coffee": {"title": "Кофе для всего отдела", "price": 400, "rep": 3,
               "desc": "+3 к репутации. Мелочь, а приятно."},
}


def _d_(tid: str) -> Path:
    return WORK / tid


def _read(p: Path) -> str:
    try:
        return p.read_text(errors="replace")
    except Exception:
        return ""


# =========================================================================== artifacts
def _setup_s1():
    d = _d_("s1"); d.mkdir(parents=True, exist_ok=True)
    (d / "README.txt").write_text(
        "Новый сотрудник, Анна (бухгалтерия), будет заходить на сервер по ключу.\n"
        "Создай для неё пару ключей ed25519 ЗДЕСЬ: ~/work/s1/anna_ed25519\n")


def _check_s1():
    pub, priv = _d_("s1") / "anna_ed25519.pub", _d_("s1") / "anna_ed25519"
    if not priv.exists() or not pub.exists():
        return False, "Не вижу ~/work/s1/anna_ed25519 и .pub."
    if not _read(pub).startswith("ssh-ed25519 "):
        return False, "Ключ есть, но это не ed25519 (нужен -t ed25519)."
    if "PRIVATE KEY" not in _read(priv):
        return False, "Приватный ключ выглядит повреждённым."
    if (priv.stat().st_mode & 0o077) != 0:
        return False, "Приватный ключ доступен другим — права должны быть 600."
    return True, "Ключ ed25519 создан, права правильные."


def _setup_s2():
    d = _d_("s2"); d.mkdir(parents=True, exist_ok=True)
    env = d / "app.env"
    env.write_text("DB_HOST=10.66.0.20\nDB_USER=medapp\nDB_PASSWORD=Spring2026!\n")
    os.chmod(env, 0o666)
    (d / "README.txt").write_text(
        "Аудит: файл ~/work/s2/app.env с паролем от БД может читать и менять КТО УГОДНО (666).\n"
        "Оставь доступ только владельцу. Файл не удалять — приложению он нужен.\n")


def _check_s2():
    env = _d_("s2") / "app.env"
    if not env.exists():
        return False, "Файл ~/work/s2/app.env удалён — его нужно было защитить, а не удалять."
    mode = env.stat().st_mode & 0o777
    if mode != 0o600:
        return False, f"Сейчас права {oct(mode)[2:]}, а нужны 600 (только владелец)."
    return True, "Конфиг с паролем закрыт от посторонних."


def _setup_s3():
    d = _d_("s3") / "var"
    shutil.rmtree(_d_("s3"), ignore_errors=True)
    files = {"log/app.log": 120, "log/old/app.log.1": 340, "cache/img/c1.bin": 90,
             "cache/img/c2.bin": 410, "tmp/core.dump.4411": 870, "tmp/sess_ab12": 15,
             "backup/db-2026-11.sql": 620, "spool/mail/queue": 55}
    rnd = random.Random(7)
    for rel, kb in files.items():
        p = d / rel; p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(bytes(rnd.getrandbits(8) for _ in range(kb * 1024)))
    (_d_("s3") / "README.txt").write_text(
        "Мониторинг: диск сервера заполнен. В ~/work/s3/var найди САМЫЙ большой файл\n"
        "и запиши его имя в ~/work/s3/answer.txt\n")


def _check_s3():
    a = _read(_d_("s3") / "answer.txt")
    if not a.strip():
        return False, "~/work/s3/answer.txt пустой или отсутствует."
    if "core.dump.4411" in a:
        return True, "Верно: аварийный дамп core.dump.4411 съел место."
    return False, "Это не самый большой файл. Подсказка: du / find -size / ls -S."


def _setup_s4():
    d = _d_("s4"); shutil.rmtree(d, ignore_errors=True)
    logs = d / "logs"; logs.mkdir(parents=True)
    for n in ("app.log", "auth.log", "error.log"):
        (logs / n).write_text(f"{n}: " + "запись журнала\n" * 200)
    (d / "README.txt").write_text(
        "Упакуй все *.log из ~/work/s4/logs в архив ~/work/s4/logs-archive.tar.gz,\n"
        "а сами .log-файлы удали из папки (освобождаем место).\n")


def _check_s4():
    d = _d_("s4"); arc = d / "logs-archive.tar.gz"
    if not arc.exists():
        return False, "Нет архива ~/work/s4/logs-archive.tar.gz."
    try:
        with tarfile.open(arc, "r:gz") as t:
            names = {Path(m.name).name for m in t.getmembers() if m.isfile()}
    except Exception:
        return False, "Архив не читается как tar.gz."
    need = {"app.log", "auth.log", "error.log"}
    if not need <= names:
        return False, f"В архиве не хватает: {', '.join(sorted(need - names))}."
    left = list((d / "logs").glob("*.log")) if (d / "logs").exists() else []
    if left:
        return False, "Архив есть, но .log-файлы всё ещё лежат в папке."
    return True, "Логи заархивированы, место освобождено."


def _setup_s5():
    d = _d_("s5"); d.mkdir(parents=True, exist_ok=True)
    (d / "nginx.conf").write_text(
        "worker_processes auto;\nevents { worker_connections 1024; }\nhttp {\n"
        "  upstream medportal {\n    server 127.0.0.1:8743 max_fails=3;\n  }\n"
        "  server {\n    listen 80;\n    listen 443 ssl;\n    server_name portal.medtech.lab;\n"
        "    location / { proxy_pass http://medportal; }\n  }\n}\n")
    (d / "README.txt").write_text(
        "Разработчики спрашивают: на каком порту реально работает приложение за nginx?\n"
        "Найди в ~/work/s5/nginx.conf и запиши номер порта в ~/work/s5/answer.txt\n")


def _check_s5():
    a = _read(_d_("s5") / "answer.txt")
    nums = "".join(ch if ch.isdigit() else " " for ch in a).split()
    if "8743" in nums:
        return True, "Верно: приложение слушает 8743, nginx проксирует на него."
    if {"80", "443"} & set(nums):
        return False, "80/443 — это порты самого nginx. Нужен порт приложения (upstream)."
    return False, "Порт не найден в answer.txt."


# ---- incidents (fictional hacker group, documentation-range IPs)
def _setup_i1():
    d = _d_("i1"); d.mkdir(parents=True, exist_ok=True)
    rnd = random.Random(11); lines = []
    for i in range(400):
        m, s = divmod(i * 7, 60)
        if rnd.random() < 0.55:
            ip, user = "198.51.100.23", rnd.choice(["root", "admin", "postgres", "oracle", "test"])
            lines.append(f"Dec 07 03:{m % 60:02d}:{s:02d} srv sshd[{2000+i}]: Failed password for {user} from {ip} port {40000+i} ssh2")
        elif rnd.random() < 0.08:
            lines.append(f"Dec 07 03:{m % 60:02d}:{s:02d} srv sshd[{2000+i}]: Failed password for ivanov from 198.51.100.99 port {50000+i} ssh2")
        else:
            lines.append(f"Dec 07 03:{m % 60:02d}:{s:02d} srv sshd[{2000+i}]: Accepted publickey for analyst from 10.66.0.5 port {50000+i} ssh2")
    (d / "auth.log").write_text("\n".join(lines) + "\n")
    (d / "README.txt").write_text(
        f"⚠ ИНЦИДЕНТ. Группа {HACKERS} подбирает пароли к SSH.\n"
        "Найди в ~/work/i1/auth.log IP, с которого идёт перебор (больше всего неудач),\n"
        "и добавь его в блок-лист ~/work/i1/blocklist.txt (по одному IP в строке).\n"
        "Не заблокируй своих! 10.66.0.5 — наш аналитик.\n")


def _check_i1():
    b = _read(_d_("i1") / "blocklist.txt")
    if "10.66.0.5" in b:
        return False, "Ты заблокировал нашего аналитика 10.66.0.5! Убери его из списка."
    if "198.51.100.23" in b:
        return True, "Атакующий 198.51.100.23 заблокирован. Перебор остановлен."
    if "198.51.100.99" in b:
        return False, "198.51.100.99 — сотрудник, забывший пароль (пара ошибок). Ищи того, у кого их сотни."
    return False, "В блок-листе нет IP атакующего."


def _setup_i2():
    d = _d_("i2"); d.mkdir(parents=True, exist_ok=True)
    rnd = random.Random(23); lines = []
    paths = ["/", "/doctors", "/schedule", "/static/app.js", "/api/patients/12", "/portal/login"]
    for i in range(300):
        ip = rnd.choice(["10.66.0.31", "10.66.0.32", "10.66.0.40", "10.66.0.41"])
        lines.append(f'{ip} - - [07/Dec/2026:11:{i//6 % 60:02d}:{i % 60:02d} +0300] "GET {rnd.choice(paths)} HTTP/1.1" 200 {rnd.randint(300,9000)}')
    attack = ["q=ivan'", "q=ivan'+OR+'1'='1", "q='+UNION+SELECT+key,value+FROM+config--",
              "q='+UNION+SELECT+name,sql+FROM+sqlite_master--"]
    for j, q in enumerate(attack):
        lines.insert(120 + j * 40, f'203.0.113.45 - - [07/Dec/2026:11:{20+j:02d}:05 +0300] "GET /api/search?{q} HTTP/1.1" {500 if j == 0 else 200} 812')
    (d / "access.log").write_text("\n".join(lines) + "\n")
    (d / "README.txt").write_text(
        f"⚠ ИНЦИДЕНТ. {HACKERS} атакуют портал. В ~/work/i2/access.log найди SQL-инъекцию.\n"
        "Запиши в ~/work/i2/answer.txt: IP атакующего и атакуемый путь (например /api/xxx).\n")


def _check_i2():
    a = _read(_d_("i2") / "answer.txt")
    ok_ip, ok_path = "203.0.113.45" in a, "/api/search" in a
    if ok_ip and ok_path:
        return True, "Верно: 203.0.113.45 вытаскивал таблицы через /api/search (UNION SELECT)."
    if ok_ip:
        return False, "IP верный, но не указан атакуемый путь."
    if ok_path:
        return False, "Путь верный, но IP атакующего не тот / не указан."
    return False, "Ни IP, ни путь атаки не найдены. Ищи кавычки, UNION, OR '1'='1'."


def _setup_i3():
    d = _d_("i3"); shutil.rmtree(d, ignore_errors=True)
    www = d / "www"
    files = {
        "index.php": "<?php include 'header.php'; echo 'Добро пожаловать'; ?>\n",
        "header.php": "<?php echo '<h1>МедТехСервис</h1>'; ?>\n",
        "contact.php": "<?php $m = htmlspecialchars($_POST['msg'] ?? ''); mail('info@medtech.lab','msg',$m); ?>\n",
        "uploads/avatar.png": "PNG-ish placeholder\n",
        "uploads/thumb.php": "<?php @eval(base64_decode($_POST['c'])); ?>\n",
        "lib/db.php": "<?php $pdo = new PDO($dsn, $u, $p); ?>\n",
    }
    for rel, txt in files.items():
        p = www / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_text(txt)
    (d / "quarantine").mkdir()
    (d / "README.txt").write_text(
        f"⚠ ИНЦИДЕНТ. Похоже, {HACKERS} залили веб-шелл в ~/work/i3/www.\n"
        "Найди вредоносный файл и ПЕРЕМЕСТИ его в ~/work/i3/quarantine/ (не удаляй — это улика).\n")


def _check_i3():
    d = _d_("i3")
    if (d / "www" / "uploads" / "thumb.php").exists():
        return False, "Вредоносный файл всё ещё в веб-папке."
    if (d / "quarantine" / "thumb.php").exists():
        return True, "Веб-шелл thumb.php изолирован в карантине, улика сохранена."
    return False, "В карантине нет вредоносного файла (если удалил — улика потеряна)."


# ---- digital detective (fictional school, lab-internal addresses)
def _setup_d1():
    d = _d_("d1"); d.mkdir(parents=True, exist_ok=True)
    acc = [
        '10.20.5.14 - - [07/Dec/2026:13:40:02 +0300] "GET /schedule HTTP/1.1" 200 4410',
        '10.20.5.80 - - [07/Dec/2026:13:51:19 +0300] "GET /admin/ HTTP/1.1" 403 210',
        '10.20.5.80 - - [07/Dec/2026:13:51:30 +0300] "POST /admin/login.php HTTP/1.1" 403 210',
        '10.20.5.22 - - [07/Dec/2026:13:58:44 +0300] "GET /news HTTP/1.1" 200 6120',
        '10.20.5.37 - - [07/Dec/2026:14:01:50 +0300] "POST /admin/login.php HTTP/1.1" 302 0',
        '10.20.5.37 - - [07/Dec/2026:14:02:11 +0300] "POST /admin/upload.php HTTP/1.1" 200 88',
        '10.20.5.37 - - [07/Dec/2026:14:02:15 +0300] "GET /index.html HTTP/1.1" 200 97',
        '10.20.5.14 - - [07/Dec/2026:14:05:40 +0300] "GET /index.html HTTP/1.1" 200 97',
    ]
    (d / "portal_access.log").write_text("\n".join(acc) + "\n")
    (d / "dhcp.log").write_text(
        "2026-12-07 08:01:12 DHCPACK on 10.20.5.37 to 3c:52:82:aa:10:07 (CLASS-PC-07)\n"
        "2026-12-07 08:02:40 DHCPACK on 10.20.5.80 to 3c:52:82:aa:10:21 (CLASS-PC-21)\n"
        "2026-12-07 13:30:40 DHCPACK on 10.20.5.37 to 3c:52:82:aa:10:12 (CLASS-PC-12)\n"
        "2026-12-07 15:10:03 DHCPACK on 10.20.5.37 to 3c:52:82:aa:10:03 (LIB-PC-03)\n")
    (d / "logon_events.csv").write_text(
        "time,event,host,account\n"
        "2026-12-07 13:31:02,logon,CLASS-PC-12,student_m4\n"
        "2026-12-07 13:50:10,logoff,CLASS-PC-12,student_m4\n"
        "2026-12-07 13:49:30,logon,CLASS-PC-21,student_p2\n"
        "2026-12-07 13:55:47,logon,CLASS-PC-12,student_k7\n"
        "2026-12-07 14:20:05,logoff,CLASS-PC-12,student_k7\n"
        "2026-12-07 15:12:00,logon,LIB-PC-03,librarian\n")
    (d / "README.txt").write_text(
        "🔎 РАССЛЕДОВАНИЕ (учебное, все данные выдуманы).\n"
        "Школа-клиент: главную страницу портала подменили (дефейс). Ты — админ ЭТОЙ сети,\n"
        "у тебя есть только её собственные журналы:\n"
        "  portal_access.log  — кто и когда заходил на портал (IP)\n"
        "  dhcp.log           — какой IP какому компьютеру выдан и когда\n"
        "  logon_events.csv   — кто входил на какой компьютер\n"
        "Восстанови цепочку IP → компьютер → учётная запись НА МОМЕНТ атаки.\n"
        "Запиши в ~/work/d1/answer.txt имя компьютера и учётную запись.\n\n"
        "Важно: так расследуют только внутри СВОЕЙ сети. Узнать человека по внешнему IP\n"
        "через провайдера можно лишь по официальному запросу правоохранительных органов.\n")


def _check_d1():
    a = _read(_d_("d1") / "answer.txt").lower()
    host, acct = "class-pc-12" in a, "student_k7" in a
    if "class-pc-07" in a or "lib-pc-03" in a:
        return False, "Этому компьютеру IP 10.20.5.37 принадлежал в другое время. Смотри время атаки (14:02)."
    if "student_m4" in a:
        return False, "student_m4 вышел из системы в 13:50 — до атаки. Проверь logoff."
    if "class-pc-21" in a or "student_p2" in a:
        return False, "10.20.5.80 только безуспешно стучался (403). Ищи успешную загрузку."
    if host and acct:
        return True, "Дело раскрыто: 14:02 → 10.20.5.37 → CLASS-PC-12 → student_k7. Отчёт ушёл директору."
    if host:
        return False, "Компьютер верный. Теперь определи, кто за ним сидел в 14:02."
    return False, "Цепочка не найдена. Начни с успешного POST /admin/upload.php."


def _setup_r1():
    d = _d_("r1"); d.mkdir(parents=True, exist_ok=True)
    (d / "README.txt").write_text(
        "Руководство ждёт отчёт об инциденте с SSH-перебором.\n"
        "Напиши ~/work/r1/report.md (markdown), обязательно разделы:\n"
        "  ## Хронология   ## Индикаторы   ## Меры\n"
        "Укажи IP атакующего. Минимум ~300 символов — коротко, но по делу.\n")


def _check_r1():
    t = _read(_d_("r1") / "report.md")
    if not t.strip():
        return False, "Нет файла ~/work/r1/report.md."
    low = t.lower()
    miss = [h for h in ("хронолог", "индикатор", "мер") if f"## {h}" not in low.replace("##  ", "## ")]
    if miss:
        return False, "Не хватает разделов: " + ", ".join("## " + m + "…" for m in miss)
    if "198.51.100.23" not in t:
        return False, "В отчёте не указан IP атакующего."
    if len(t) < 300:
        return False, f"Слишком коротко ({len(t)} симв.). Руководству нужны детали."
    return True, "Отчёт принят руководством."


# ---- more sysadmin work
def _setup_s6():
    d = _d_("s6"); d.mkdir(parents=True, exist_ok=True)
    (d / "data").mkdir(exist_ok=True)
    (d / "data" / "patients.csv").write_text("id,name\n1,Иванов\n2,Петрова\n")
    (d / "README.txt").write_text(
        "Бэкапов базы нет вообще. Нужно:\n"
        "  1) скрипт ~/work/s6/backup.sh (исполняемый), который упаковывает ~/work/s6/data\n"
        "     в ~/work/s6/backups/data-ДАТА.tar.gz (дата через $(date +%F));\n"
        "  2) запустить его один раз;\n"
        "  3) строку расписания cron «каждый день в 03:00» записать в ~/work/s6/crontab.txt\n")


def _check_s6():
    d = _d_("s6"); sc = d / "backup.sh"
    if not sc.exists():
        return False, "Нет скрипта ~/work/s6/backup.sh."
    if not os.access(sc, os.X_OK):
        return False, "Скрипт не исполняемый (chmod +x)."
    arcs = list((d / "backups").glob("data-*.tar.gz")) if (d / "backups").exists() else []
    if not arcs:
        return False, "Не вижу архива ~/work/s6/backups/data-ДАТА.tar.gz — скрипт запускали?"
    try:
        with tarfile.open(arcs[-1], "r:gz") as t:
            if not any(m.name.endswith("patients.csv") for m in t.getmembers()):
                return False, "В архиве нет patients.csv."
    except Exception:
        return False, "Архив повреждён."
    cron = [l.split() for l in _read(d / "crontab.txt").splitlines() if l.strip() and not l.startswith("#")]
    if not any(len(f) >= 6 and f[0] == "0" and f[1] == "3" and f[2:5] == ["*", "*", "*"] and "backup.sh" in " ".join(f[5:]) for f in cron):
        return False, "Строка cron неверна. Формат: минута час день месяц день_недели команда."
    return True, "Бэкап работает и стоит в расписании на 03:00."


def _setup_s7():
    import subprocess
    d = _d_("s7"); d.mkdir(parents=True, exist_ok=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "4",
                    "-subj", "/CN=portal.medtech.lab", "-keyout", str(d / "portal.key"),
                    "-out", str(d / "portal.crt")], capture_output=True, timeout=30)
    os.chmod(d / "portal.key", 0o600)
    (d / "README.txt").write_text(
        "Клиенты жалуются: «скоро сайт будет небезопасным». Проверь сертификат\n"
        "~/work/s7/portal.crt: до какой даты он действует? Дату (ГГГГ-ММ-ДД) запиши\n"
        "в ~/work/s7/answer.txt\n")


def _check_s7():
    import datetime, subprocess
    out = subprocess.run(["openssl", "x509", "-enddate", "-noout", "-in", str(_d_("s7") / "portal.crt")],
                         capture_output=True, text=True).stdout.strip().split("=", 1)[-1]
    try:
        end = datetime.datetime.strptime(" ".join(out.split()[:-1]), "%b %d %H:%M:%S %Y").date()
    except Exception:
        return False, "Сертификат не читается — откройте тикет заново."
    a = _read(_d_("s7") / "answer.txt")
    if end.isoformat() in a or end.strftime("%d.%m.%Y") in a:
        return True, f"Верно: сертификат истекает {end.isoformat()} — пора продлевать."
    return False, "Дата не совпадает. openssl x509 -enddate -noout -in portal.crt"


def _setup_s8():
    d = _d_("s8"); d.mkdir(parents=True, exist_ok=True)
    (d / "passwd").write_text(
        "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\npostgres:x:111:118::/var/lib/postgresql:/bin/bash\n"
        "sysbackup:x:0:0:backup service:/var/backups:/bin/bash\nanalyst:x:1000:1000:Analyst:/home/analyst:/bin/bash\n"
        "anna:x:1001:1001:Anna:/home/anna:/bin/bash\n")
    (d / "README.txt").write_text(
        "Аудит: в копии /etc/passwd сервера (~/work/s8/passwd) есть «лишний» суперпользователь —\n"
        "кроме root, у кого-то uid 0. Это классический бэкдор. Имя учётки запиши в ~/work/s8/answer.txt\n")


def _check_s8():
    a = _read(_d_("s8") / "answer.txt").split()
    if "sysbackup" in a and "root" not in a:
        return True, "Верно: sysbackup с uid 0 — скрытый root. Блокируем и расследуем."
    if "root" in a:
        return False, "root и должен иметь uid 0. Нужен ДРУГОЙ пользователь с uid 0."
    return False, "Не то. awk -F: '$3==0' passwd"


# ---- more incidents
def _setup_i4():
    d = _d_("i4"); shutil.rmtree(d, ignore_errors=True)
    share, bk = d / "share", d / "backup"
    share.mkdir(parents=True); bk.mkdir()
    docs = {"договор_поставки.txt": "Договор №44 на поставку томографа.\n",
            "график_смен.txt": "Пн: Иванов, Вт: Петрова, Ср: Сидоров\n",
            "прайс.txt": "МРТ — 6500, КТ — 4200, УЗИ — 1800\n"}
    for n, t in docs.items():
        (bk / n).write_text(t)
        (share / (n + ".locked")).write_bytes(bytes(b ^ 0x5A for b in t.encode()))
    (share / "КАК_ВЕРНУТЬ_ФАЙЛЫ.txt").write_text(f"Ваши файлы зашифрованы {HACKERS}. Платите 2 BTC.\n")
    (d / "ps.txt").write_text(
        "USER   PID  %CPU COMMAND\nroot     1   0.0 /sbin/init\nwww-data 812 0.3 nginx: worker process\n"
        "postgres 903 1.1 postgres: writer\nanalyst 4410 97.8 /tmp/.cache/kworker_upd --encrypt /srv/share\n"
        "analyst 4501 0.0 bash\n")
    (d / "README.txt").write_text(
        f"⚠ ИНЦИДЕНТ. Шифровальщик {HACKERS} в общей папке ~/work/i4/share.\n"
        "Выкуп НЕ платим. Нужно:\n  1) найти процесс-шифровальщик в ~/work/i4/ps.txt и записать его путь в ~/work/i4/answer.txt;\n"
        "  2) восстановить документы из ~/work/i4/backup в share и удалить *.locked и записку.\n")


def _check_i4():
    d = _d_("i4")
    if "/tmp/.cache/kworker_upd" not in _read(d / "answer.txt"):
        return False, "Не указан путь процесса-шифровальщика (смотри, кто ест 97% CPU)."
    left = list((d / "share").glob("*.locked")) + list((d / "share").glob("КАК_ВЕРНУТЬ*"))
    if left:
        return False, "В share остались зашифрованные файлы или записка вымогателей."
    for f in (d / "backup").iterdir():
        if _read(d / "share" / f.name) != _read(f):
            return False, f"Документ {f.name} не восстановлен из бэкапа."
    return True, "Шифровальщик найден, документы восстановлены из бэкапа. Выкуп не понадобился."


def _setup_i5():
    d = _d_("i5"); d.mkdir(parents=True, exist_ok=True)
    (d / "mail.eml").write_text(
        "Return-Path: <noreply@medtech-pay.example>\nReceived: from mx.medtech-pay.example ([203.0.113.77])\n"
        "From: =?utf-8?b?0JHRg9GF0LPQsNC70YLQtdGA0LjRjw==?= <buh@medtech.lab>\nReply-To: buh-office@medtech-pay.example\n"
        "To: all@medtech.lab\nSubject: Срочно: подтвердите данные для зарплаты\n"
        "Content-Type: text/html; charset=utf-8\n\n"
        "<p>Коллеги, до 18:00 подтвердите карту, иначе зарплата не придёт.</p>\n"
        "<p><a href=\"http://login.medtech-pay.example/salary?id=all\">https://portal.medtech.lab/salary</a></p>\n")
    (d / "README.txt").write_text(
        f"⚠ ИНЦИДЕНТ. {HACKERS} разослали всем письмо «от бухгалтерии» (~/work/i5/mail.eml).\n"
        "Наш настоящий домен — medtech.lab. Найди поддельный домен злоумышленников\n"
        "и запиши его в ~/work/i5/dns_blocklist.txt. Свой домен не блокируй!\n")


def _check_i5():
    b = _read(_d_("i5") / "dns_blocklist.txt")
    lines = [l.strip().lower() for l in b.splitlines() if l.strip()]
    if any(l == "medtech.lab" or l.endswith(".medtech.lab") for l in lines):
        return False, "Ты заблокировал собственный домен компании — почта встала!"
    if any("medtech-pay.example" in l for l in lines):
        return True, "Фишинговый домен medtech-pay.example заблокирован. Ссылка маскировалась под portal.medtech.lab."
    return False, "Поддельный домен не найден. Смотри Return-Path, Reply-To и реальный href ссылки."


# ---- second case: changed grades in a school e-journal (fictional)
def _setup_d2():
    d = _d_("d2"); d.mkdir(parents=True, exist_ok=True)
    (d / "journal_app.log").write_text(
        "2026-12-07 08:15:02 LOGIN ok user=petrova ip=10.30.0.12\n"
        "2026-12-07 08:20:40 GRADE student=student_v3 subject=math 3->3 by=petrova\n"
        "2026-12-07 16:02:10 LOGOUT user=petrova\n"
        "2026-12-07 23:39:51 LOGIN fail user=petrova ip=10.30.1.55\n"
        "2026-12-07 23:41:07 LOGIN ok user=petrova ip=10.30.1.55\n"
        "2026-12-07 23:42:30 GRADE student=student_v3 subject=math 2->5 by=petrova\n"
        "2026-12-07 23:42:51 GRADE student=student_v3 subject=physics 3->5 by=petrova\n"
        "2026-12-07 23:43:15 GRADE student=student_v3 subject=history 2->5 by=petrova\n"
        "2026-12-07 23:44:02 LOGOUT user=petrova\n")
    (d / "hr_note.txt").write_text("Петрова Е.А. (учитель математики) в отпуске с 05.12 по 15.12, за городом.\n")
    (d / "wifi_dhcp.log").write_text(
        "2026-12-07 18:10:12 DHCPACK on 10.30.1.55 to 7c:2a:31:9e:10:04\n"
        "2026-12-07 23:30:44 DHCPACK on 10.30.1.55 to 3c:91:0a:44:5f:e2\n")
    (d / "radius.log").write_text(
        "2026-12-07 18:10:09 Auth OK user=guard_night mac=7c:2a:31:9e:10:04 ssid=School-Staff\n"
        "2026-12-07 23:30:41 Auth OK user=student_v3 mac=3c:91:0a:44:5f:e2 ssid=School-Students\n")
    (d / "README.txt").write_text(
        "🔎 РАССЛЕДОВАНИЕ №2 (учебное, данные выдуманы). В электронном дневнике ночью\n"
        "исправили оценки — от имени учителя, который в отпуске. Логи школьной сети:\n"
        "  journal_app.log  — входы и изменения в дневнике\n"
        "  wifi_dhcp.log    — какой IP какому устройству (MAC) выдан\n"
        "  radius.log       — под какой учёткой устройство вошло в Wi-Fi\n"
        "Запиши в ~/work/d2/answer.txt MAC-адрес устройства и учётную запись Wi-Fi.\n"
        "(И подумай для отчёта: как мог утечь пароль учителя?)\n")


def _check_d2():
    a = _read(_d_("d2") / "answer.txt").lower()
    if "7c:2a:31:9e:10:04" in a or "guard_night" in a:
        return False, "Охранник получал этот IP в 18:10 — до атаки адрес сменил владельца в 23:30."
    mac, acct = "3c:91:0a:44:5f:e2" in a, "student_v3" in a
    if mac and acct:
        return True, ("Дело раскрыто: 23:41 вход под petrova с 10.30.1.55 → MAC 3c:91:0a:44:5f:e2 → Wi-Fi учётка "
                      "student_v3, тот самый ученик, чьи оценки «исправлены». Пароль учителя меняем, включаем 2FA.")
    if acct:
        return False, "Учётка верная — добавь MAC-адрес устройства."
    if mac:
        return False, "MAC верный — теперь найди, под какой учёткой оно вошло в Wi-Fi (radius.log)."
    return False, "Начни с ночного входа petrova в journal_app.log: какой IP?"


# =========================================================================== ticket catalogue
TICKETS = {
    "s1": {"kind": "admin", "from": "HR · Ольга", "title": "Доступ для нового сотрудника",
           "reward": 350, "setup": _setup_s1, "check": _check_s1,
           "body": "Анна выходит завтра. Нужен SSH-ключ ed25519 в ~/work/s1/anna_ed25519.",
           "hint": "ssh-keygen -t ed25519 -f ~/work/s1/anna_ed25519 -N ''"},
    "s2": {"kind": "admin", "from": "Аудит · Сергей", "title": "Пароль от БД виден всем",
           "reward": 300, "setup": _setup_s2, "check": _check_s2,
           "body": "Аудит нашёл ~/work/s2/app.env с правами 666. Исправь.",
           "hint": "chmod 600 ~/work/s2/app.env  (проверь: ls -l)"},
    "s3": {"kind": "admin", "from": "Мониторинг", "title": "Диск заполнен на 97%",
           "reward": 400, "setup": _setup_s3, "check": _check_s3,
           "body": "Найди, что съело место в ~/work/s3/var. Имя файла — в answer.txt.",
           "hint": "find ~/work/s3/var -type f -printf '%s %p\\n' | sort -n | tail -3"},
    "s4": {"kind": "admin", "from": "Мониторинг", "title": "Ротация журналов",
           "reward": 400, "setup": _setup_s4, "check": _check_s4,
           "body": "Заархивируй логи из ~/work/s4/logs и удали оригиналы.",
           "hint": "cd ~/work/s4 && tar czf logs-archive.tar.gz -C logs . && rm logs/*.log"},
    "s5": {"kind": "admin", "from": "Разработка · Тимур", "title": "Какой порт у приложения?",
           "reward": 300, "setup": _setup_s5, "check": _check_s5,
           "body": "Разберись в ~/work/s5/nginx.conf, на каком порту живёт приложение.",
           "hint": "grep -n 'server ' ~/work/s5/nginx.conf — смотри блок upstream"},
    "d1": {"kind": "detective", "from": "Клиент · Школа №14", "title": "Кто взломал школьный портал?",
           "reward": 2000, "setup": _setup_d1, "check": _check_d1,
           "body": "Главную страницу подменили. Восстанови цепочку по журналам сети школы.",
           "hint": "grep upload portal_access.log → время и IP; затем dhcp.log (последняя аренда ДО 14:02); затем logon/logoff в csv."},
    "r1": {"kind": "report", "from": "Директор · Виктор Павлович", "title": "Отчёт об SSH-инциденте",
           "reward": 800, "setup": _setup_r1, "check": _check_r1, "requires": "i1",
           "body": "Опиши, что произошло ночью с SSH, и что ты сделал.",
           "hint": "nano ~/work/r1/report.md — три раздела ##, IP атакующего, что заблокировано."},
    "s6": {"kind": "admin", "from": "Главврач", "title": "Бэкапов базы нет вообще!",
           "reward": 600, "setup": _setup_s6, "check": _check_s6, "requires": "s4",
           "body": "Настрой резервное копирование данных и поставь его в расписание (cron).",
           "hint": "printf '#!/bin/bash\\nmkdir -p ~/work/s6/backups\\ntar czf ~/work/s6/backups/data-$(date +%F).tar.gz -C ~/work/s6 data\\n' > backup.sh; chmod +x backup.sh; ./backup.sh; echo '0 3 * * * ~/work/s6/backup.sh' > crontab.txt"},
    "s7": {"kind": "admin", "from": "Поддержка", "title": "Сертификат сайта скоро истечёт?",
           "reward": 450, "setup": _setup_s7, "check": _check_s7, "requires": "s5",
           "body": "Проверь срок действия TLS-сертификата портала.",
           "hint": "openssl x509 -enddate -noout -in ~/work/s7/portal.crt  (переведи в ГГГГ-ММ-ДД)"},
    "s8": {"kind": "admin", "from": "Аудит · Сергей", "title": "Лишний суперпользователь",
           "reward": 500, "setup": _setup_s8, "check": _check_s8, "requires": "s2",
           "body": "В копии /etc/passwd найди скрытого root.",
           "hint": "awk -F: '$3==0 {print $1}' ~/work/s8/passwd"},
    "d2": {"kind": "detective", "from": "Клиент · Гимназия №3", "title": "Кто исправил оценки в дневнике?",
           "reward": 2500, "setup": _setup_d2, "check": _check_d2, "requires": "d1",
           "body": "Ночью оценки поменяли от имени учителя в отпуске. Найди устройство и учётку.",
           "hint": "grep 'LOGIN ok' journal_app.log → IP и время; wifi_dhcp.log → MAC на это время; radius.log → учётка."},
    "i4": {"kind": "incident", "from": "🚨 SOC-алерт", "title": f"{HACKERS}: шифровальщик в общей папке",
           "reward": 1500, "setup": _setup_i4, "check": _check_i4,
           "body": "Файлы стали *.locked, лежит записка с требованием выкупа.",
           "hint": "sort -k3 -n ps.txt | tail -1; cp backup/* share/; rm share/*.locked share/КАК_ВЕРНУТЬ*"},
    "i5": {"kind": "incident", "from": "🚨 SOC-алерт", "title": f"{HACKERS}: фишинг «от бухгалтерии»",
           "reward": 1200, "setup": _setup_i5, "check": _check_i5,
           "body": "Всем пришло письмо про зарплату. Найди и заблокируй фишинговый домен.",
           "hint": "grep -iE 'return-path|reply-to|href' ~/work/i5/mail.eml"},
    "i1": {"kind": "incident", "from": "🚨 SOC-алерт", "title": f"{HACKERS}: перебор паролей SSH",
           "reward": 1200, "setup": _setup_i1, "check": _check_i1,
           "body": "Сотни неудачных входов. Найди атакующего и заблокируй.",
           "hint": "grep 'Failed' ~/work/i1/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -n"},
    "i2": {"kind": "incident", "from": "🚨 SOC-алерт", "title": f"{HACKERS}: SQL-инъекция на портале",
           "reward": 1200, "setup": _setup_i2, "check": _check_i2,
           "body": "WAF молчит, но в логах странные запросы. Найди источник и цель.",
           "hint": "grep -iE \"union|'\" ~/work/i2/access.log"},
    "i3": {"kind": "incident", "from": "🚨 SOC-алерт", "title": f"{HACKERS}: веб-шелл на сервере",
           "reward": 1200, "setup": _setup_i3, "check": _check_i3,
           "body": "Антивирус ругается на веб-папку. Найди шелл и изолируй.",
           "hint": "grep -rlE 'eval|base64_decode|system\\(' ~/work/i3/www"},
}
INITIAL = ["s1", "s2", "s3", "s4", "s5", "d1"]
INCIDENT_POOL = ["i1", "i2", "i3", "i4", "i5"]


# =========================================================================== state
def _now() -> float:
    return time.time()


def _rank(earned: int) -> str:
    r = RANKS[0][1]
    for need, name in RANKS:
        if earned >= need:
            r = name
    return r


def _new_state(name: str) -> dict:
    return {"name": (name or "Сотрудник")[:40], "money": START_MONEY, "rep": START_REP,
            "earned": 0, "started": _now(), "fired": False, "fired_reason": "",
            "tickets": {t: {"status": "new", "created": _now()} for t in INITIAL},
            "next_incident_at": _now() + random.randint(INC_MIN, INC_MAX),
            "incident_order": random.sample(INCIDENT_POOL, len(INCIDENT_POOL)),
            "events": [{"t": _now(), "kind": "info",
                        "text": f"Добро пожаловать в {COMPANY}! Разбери входящие тикеты."}]}


def _load() -> dict | None:
    try:
        return json.loads(STATE_FILE.read_text())
    except Exception:
        return None


def _save(s: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(s, ensure_ascii=False))
    tmp.replace(STATE_FILE)


def _event(s: dict, kind: str, text: str) -> None:
    s["events"].append({"t": _now(), "kind": kind, "text": text})
    s["events"] = s["events"][-40:]


def _rep(s: dict, delta: int) -> None:
    s["rep"] = max(0, min(100, s["rep"] + delta))
    if s["rep"] <= 0 and not s["fired"]:
        s["fired"] = True
        s["fired_reason"] = s.get("fired_reason") or "Репутация упала до нуля."
        _event(s, "fired", "Вас уволили. " + s["fired_reason"])


def _tick(s: dict) -> None:
    """Advance time: spawn incidents, fail overdue ones."""
    if s["fired"]:
        return
    now = _now()
    for tid, t in s["tickets"].items():
        if TICKETS[tid]["kind"] == "incident" and t["status"] in ("new", "open") and now > t.get("deadline", now + 1):
            t["status"] = "failed"
            s["fired_reason"] = f"{HACKERS} довели атаку до конца, пока инцидент «{TICKETS[tid]['title']}» висел без ответа."
            _event(s, "fail", f"Дедлайн сорван: {TICKETS[tid]['title']}. Данные утекли. −30 репутации.")
            _rep(s, -30)
            s["next_incident_at"] = now + random.randint(INC_MIN, INC_MAX)
    active = any(TICKETS[t]["kind"] == "incident" and v["status"] in ("new", "open") for t, v in s["tickets"].items())
    pool = [t for t in s.get("incident_order", INCIDENT_POOL) if t not in s["tickets"]]
    if not active and pool and s.get("next_incident_at") and now >= s["next_incident_at"]:
        tid = pool[0]
        s["tickets"][tid] = {"status": "new", "created": now, "deadline": now + INCIDENT_DEADLINE}
        s["next_incident_at"] = None
        _event(s, "alarm", f"🚨 АТАКА! {TICKETS[tid]['title']}. На ответ {INCIDENT_DEADLINE // 60} мин.")
    for tid, spec in TICKETS.items():
        req = spec.get("requires")
        if req and tid not in s["tickets"] and s["tickets"].get(req, {}).get("status") == "done":
            s["tickets"][tid] = {"status": "new", "created": now}
            _event(s, "info", f"Новый тикет: {spec['title']}")


def _public(s: dict) -> dict:
    now = _now()
    tickets = []
    for tid, t in s["tickets"].items():
        spec = TICKETS[tid]
        tickets.append({"id": tid, "kind": spec["kind"], "from": spec["from"], "title": spec["title"],
                        "body": spec["body"], "reward": spec["reward"], "status": t["status"],
                        "created": t["created"],
                        "seconds_left": max(0, int(t["deadline"] - now)) if "deadline" in t else None,
                        "hint": spec["hint"] if t.get("hint_bought") else None,
                        "last": t.get("last")})
    order = {"incident": 0, "detective": 1, "report": 2, "admin": 3}
    tickets.sort(key=lambda x: (x["status"] in ("done", "failed"), order[x["kind"]], x["created"]))
    return {"company": COMPANY, "name": s["name"], "money": s["money"], "rep": s["rep"],
            "earned": s["earned"], "rank": _rank(s["earned"]),
            "next_rank": next(({"name": n, "need": need} for need, n in RANKS if need > s["earned"]), None),
            "fired": s["fired"], "fired_reason": s["fired_reason"], "tickets": tickets,
            "events": s["events"][-12:], "hint_price": HINT_PRICE,
            "shop": [{"id": k, **v} for k, v in SHOP.items()],
            "done": sum(1 for t in s["tickets"].values() if t["status"] == "done")}


def _err(msg: str, code: int = 400):
    return JSONResponse({"error": msg}, status_code=code)


# =========================================================================== API
@router.get("/state")
def state():
    with _lock:
        s = _load()
        if s is None:
            return {"started": False}
        _tick(s); _save(s)
        return {"started": True, **_public(s)}


@router.post("/start")
async def start(request: Request):
    try:
        body = await request.json()
    except Exception:
        body = {}
    with _lock:
        shutil.rmtree(WORK, ignore_errors=True)
        s = _new_state(str(body.get("name", "")))
        _save(s)
        return {"started": True, **_public(s)}


@router.post("/open/{tid}")
def open_ticket(tid: str):
    with _lock:
        s = _load()
        if s is None or tid not in s["tickets"]:
            return _err("Нет такого тикета", 404)
        if s["fired"]:
            return _err("Вы уволены. Начните новую карьеру.", 409)
        t = s["tickets"][tid]
        if t["status"] == "new":
            TICKETS[tid]["setup"]()
            t["status"] = "open"
            _save(s)
        return {"ok": True, "dir": f"~/work/{tid}", **_public(s)}


@router.post("/submit/{tid}")
def submit(tid: str):
    with _lock:
        s = _load()
        if s is None or tid not in s["tickets"]:
            return _err("Нет такого тикета", 404)
        _tick(s)
        if s["fired"]:
            _save(s)
            return _err("Вы уволены. " + s["fired_reason"], 409)
        t = s["tickets"][tid]
        if t["status"] in ("done", "failed"):
            return _err("Тикет уже закрыт.", 409)
        if t["status"] == "new":
            return _err("Сначала откройте тикет — файлы появятся в ~/work/" + tid, 409)
        spec = TICKETS[tid]
        try:
            ok, msg = spec["check"]()
        except Exception as e:                       # a broken check must not crash the game
            ok, msg = False, f"Проверка не удалась: {e}"
        t["last"] = msg
        if ok:
            t["status"] = "done"
            reward = spec["reward"] // 2 if t.get("hint_bought") and spec["kind"] == "incident" else spec["reward"]
            s["money"] += reward; s["earned"] += reward
            before = _rank(s["earned"] - reward)
            _rep(s, 10 if spec["kind"] in ("incident", "detective") else 5)
            _event(s, "ok", f"✔ {spec['title']}: +{reward} ₽")
            if _rank(s["earned"]) != before:
                _event(s, "promo", f"🎉 Повышение! Теперь вы — {_rank(s['earned'])}.")
            if spec["kind"] == "incident":
                s["next_incident_at"] = _now() + random.randint(INC_MIN, INC_MAX)
        else:
            s["money"] -= 100
            _rep(s, -5)
            _event(s, "bad", f"✖ {spec['title']}: неверно. −100 ₽, −5 репутации.")
        _tick(s); _save(s)
        return {"passed": ok, "message": msg, **_public(s)}


@router.post("/hint/{tid}")
def hint(tid: str):
    with _lock:
        s = _load()
        if s is None or tid not in s["tickets"]:
            return _err("Нет такого тикета", 404)
        t = s["tickets"][tid]
        if not t.get("hint_bought"):
            if s["money"] < HINT_PRICE:
                return _err(f"Не хватает денег: подсказка стоит {HINT_PRICE} ₽.", 402)
            s["money"] -= HINT_PRICE
            t["hint_bought"] = True
            _event(s, "info", f"Куплена подсказка: −{HINT_PRICE} ₽")
            _save(s)
        return {"hint": TICKETS[tid]["hint"], **_public(s)}


@router.post("/buy/{item}")
def buy(item: str):
    with _lock:
        s = _load()
        if s is None or item not in SHOP:
            return _err("Нет такого товара", 404)
        if s["fired"]:
            return _err("Вы уволены.", 409)
        it = SHOP[item]
        if s["money"] < it["price"]:
            return _err(f"Не хватает денег ({it['price']} ₽).", 402)
        s["money"] -= it["price"]
        _rep(s, it["rep"])
        _event(s, "info", f"Покупка: {it['title']} (−{it['price']} ₽, +{it['rep']} реп.)")
        _save(s)
        return {"ok": True, **_public(s)}
