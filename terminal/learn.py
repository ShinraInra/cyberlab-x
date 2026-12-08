"""Learning hub: Linux administration for security, graded in the real terminal.

Lessons live next to the in-browser terminal: the player reads short theory,
does a real task in their shell (the same container this server runs in), and
presses "Проверить" — the server runs a fixed check command and sees the real
result. A few root-only topics are taught as theory + quiz instead.

Categories are shown as a grid of cards; each opens its lessons. All content is
in Russian and offline (no external calls).
"""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

HOME = Path(os.environ.get("TERM_WORKDIR", os.path.expanduser("~")))
router = APIRouter(prefix="/learn", tags=["learn"])

# --------------------------------------------------------------------------- sample artifacts
AUTH_LOG = """\
Dec 07 10:00:01 web sshd[811]: Accepted password for analyst from 10.66.0.5 port 50122 ssh2
Dec 07 10:01:14 web sshd[842]: Failed password for root from 185.22.63.11 port 40110 ssh2
Dec 07 10:01:16 web sshd[842]: Failed password for root from 185.22.63.11 port 40111 ssh2
Dec 07 10:01:19 web sshd[842]: Failed password for root from 185.22.63.11 port 40112 ssh2
Dec 07 10:01:25 web sshd[845]: Failed password for admin from 185.22.63.11 port 40140 ssh2
Dec 07 10:02:03 web sshd[850]: Failed password for root from 185.22.63.11 port 40180 ssh2
Dec 07 10:02:40 web sshd[861]: Failed password for postgres from 185.22.63.11 port 40220 ssh2
Dec 07 10:03:11 web sshd[870]: Failed password for root from 185.22.63.11 port 40260 ssh2
Dec 07 10:05:02 web sshd[905]: Accepted password for analyst from 10.66.0.5 port 50190 ssh2
"""
FAILS = AUTH_LOG.count("Failed password")           # 7 — the answer to the log lesson


DET_ACCESS = """\
10.40.2.10 - - [08/Dec/2026:15:01:02 +0300] "GET /catalog HTTP/1.1" 200 5120
10.40.2.15 - - [08/Dec/2026:15:02:11 +0300] "GET /catalog HTTP/1.1" 200 5120
10.40.2.22 - - [08/Dec/2026:15:03:40 +0300] "GET /catalog?q=python HTTP/1.1" 200 2210
10.40.2.10 - - [08/Dec/2026:15:04:05 +0300] "GET /book/311 HTTP/1.1" 200 1800
10.40.2.15 - - [08/Dec/2026:15:06:30 +0300] "GET /catalog?q=admin HTTP/1.1" 200 300
10.40.2.15 - - [08/Dec/2026:15:09:12 +0300] "GET /robots.txt HTTP/1.1" 200 64
10.40.2.10 - - [08/Dec/2026:15:10:44 +0300] "GET /catalog HTTP/1.1" 200 5120
10.40.2.15 - - [08/Dec/2026:15:12:40 +0300] "GET /admin HTTP/1.1" 200 900
10.40.2.15 - - [08/Dec/2026:15:12:51 +0300] "POST /admin/login HTTP/1.1" 401 120
10.40.2.15 - - [08/Dec/2026:15:12:58 +0300] "POST /admin/login HTTP/1.1" 302 0
10.40.2.15 - - [08/Dec/2026:15:13:10 +0300] "GET /admin/users HTTP/1.1" 200 4400
10.40.2.22 - - [08/Dec/2026:15:14:02 +0300] "GET /book/12 HTTP/1.1" 200 1700
10.40.2.15 - - [08/Dec/2026:15:14:30 +0300] "POST /admin/users/delete?id=7 HTTP/1.1" 200 40
10.40.2.10 - - [08/Dec/2026:15:16:20 +0300] "GET /book/40 HTTP/1.1" 200 1900
10.40.2.22 - - [08/Dec/2026:15:18:00 +0300] "GET /catalog HTTP/1.1" 200 5120
10.40.2.15 - - [08/Dec/2026:15:19:45 +0300] "GET /catalog HTTP/1.1" 200 5120
"""
DET_DHCP = """\
2026-12-08 08:00:14 DHCPACK on 10.40.2.15 to 3c:52:82:bb:20:03 (LAB-PC-03)
2026-12-08 08:00:20 DHCPACK on 10.40.2.10 to 3c:52:82:bb:20:01 (LAB-PC-01)
2026-12-08 08:01:02 DHCPACK on 10.40.2.22 to 3c:52:82:bb:20:05 (LAB-PC-05)
2026-12-08 14:50:31 DHCPACK on 10.40.2.15 to 3c:52:82:bb:20:09 (LAB-PC-09)
2026-12-08 16:30:00 DHCPACK on 10.40.2.15 to 3c:52:82:bb:20:11 (LAB-PC-11)
"""
DET_LOGONS = """\
time,event,host,account
2026-12-08 08:05:00,logon,LAB-PC-03,student_n2
2026-12-08 13:40:00,logoff,LAB-PC-03,student_n2
2026-12-08 14:51:10,logon,LAB-PC-09,student_a1
2026-12-08 15:05:33,logoff,LAB-PC-09,student_a1
2026-12-08 15:07:02,logon,LAB-PC-09,student_r5
2026-12-08 15:40:18,logoff,LAB-PC-09,student_r5
2026-12-08 16:31:00,logon,LAB-PC-11,student_a1
"""


def setup_artifacts() -> None:
    """Plant practice files in the player's home (idempotent)."""
    try:
        (HOME / "logs").mkdir(parents=True, exist_ok=True)
        (HOME / "lab").mkdir(parents=True, exist_ok=True)
        (HOME / "logs" / "auth.log").write_text(AUTH_LOG)
        leak = HOME / "lab" / "leak.conf"
        leak.write_text("db_password=please-rotate-me\n")
        os.chmod(leak, 0o666)                        # world-writable on purpose (lesson L2)
        det = HOME / "detective"; det.mkdir(parents=True, exist_ok=True)
        (det / "library_access.log").write_text(DET_ACCESS)
        (det / "dhcp.log").write_text(DET_DHCP)
        (det / "logons.csv").write_text(DET_LOGONS)
        (det / "README.txt").write_text(
            "Учебное дело (все данные выдуманы): кто-то вошёл в админку библиотеки колледжа\n"
            "и удалил читателя. Журналы сети колледжа лежат здесь. Уроки — в категории\n"
            "«Цифровой детектив».\n")
        (HOME / "lab" / "readme.txt").write_text("Учебные файлы. Тренируйтесь спокойно.\n")
        (HOME / "README.txt").write_text(
            "CYBERLAB X — рабочая станция.\n"
            "Уроки открывайте слева. Задания выполняйте здесь, в терминале,\n"
            "потом нажимайте «Проверить». Файлы для практики лежат в ~/lab и ~/logs.\n")
    except Exception:
        pass


# --------------------------------------------------------------------------- content
CATEGORIES = [
    {"id": "detective", "img": "/img/cat-detective.webp", "title": "Цифровой детектив", "icon": "🕵️", "c1": "#8a1b5a", "c2": "#3a0a26",
     "desc": "С чего начинается анализ: логи, хронология, IP → компьютер → человек. Начните отсюда."},
    {"id": "linux", "img": "/img/cat-linux.webp", "title": "Линукс для безопасности", "icon": "🐧", "c1": "#1b6ca8", "c2": "#0d3550",
     "desc": "Права, журналы, SSH, шифрование, скрипты — в реальном терминале."},
    {"id": "web", "img": "/img/cat-web.webp", "title": "Веб-уязвимости", "icon": "🕸️", "c1": "#a8341b", "c2": "#4a1208",
     "desc": "SQLi, IDOR, обход пути, авторизация — на сайте-мишени."},
    {"id": "blue", "img": "/img/cat-blue.webp", "title": "Защита (Blue Team)", "icon": "🛡️", "c1": "#1b8a5a", "c2": "#0a3a26",
     "desc": "Чтение логов, обнаружение атак, устранение уязвимостей."},
    {"id": "forensics", "img": "/img/cat-forensics.webp", "title": "Форензика", "icon": "🔎", "c1": "#6a3ba8", "c2": "#2a1550",
     "desc": "Метаданные, стеганография, разбор артефактов инцидента."},
    {"id": "crypto", "img": "/img/cat-crypto.webp", "title": "Криптография и ключи", "icon": "🔐", "c1": "#a8841b", "c2": "#4a3608",
     "desc": "Хеши, шифрование файлов, SSH-ключи, пароли."},
    {"id": "net", "img": "/img/cat-net.webp", "title": "Сети и разведка", "icon": "🌐", "c1": "#1b6ca8", "c2": "#0a2a40",
     "desc": "Порты, сканирование, службы, разведка целей."},
]

# Each lesson: theory (list of paragraphs), task (what to do in the terminal),
# and either a `check` command (exit 0 = passed) or a `quiz`.
LESSONS = [
    # ---------------- Detective (start here) ----------------
    {"id": "det-ips", "cat": "detective", "title": "1. Кто самый активный?", "points": 10,
     "theory": ["Расследование всегда начинается с журналов. В веб-логе каждая строка: IP, время, запрос, код ответа.",
                "Первый вопрос: кто чаще всех обращался к сервису? `awk '{print $1}'` вырезает IP, `sort | uniq -c | sort -n` считает.",
                "Дело в ~/detective: кто-то вошёл в админку библиотеки колледжа."],
     "task": "Найдите IP, с которого больше всего запросов в ~/detective/library_access.log, и запишите его в ~/det_top.txt.",
     "cmd_hint": "awk '{print $1}' ~/detective/library_access.log | sort | uniq -c | sort -n",
     "check": 'test "$(tr -d "[:space:]" < "$HOME/det_top.txt" 2>/dev/null)" = "10.40.2.15"',
     "ok": "Верно: 10.40.2.15 — 9 запросов, включая /admin. Это наш подозреваемый адрес.",
     "fail": "Не тот IP (или лишние символы). Запишите только адрес."},
    {"id": "det-time", "cat": "detective", "title": "2. Хронология: когда всё началось", "points": 15,
     "theory": ["IP — это ещё не человек. Сначала нужно точное ВРЕМЯ: адреса в сети выдаются на время и переходят от компьютера к компьютеру.",
                "Найдите в логе момент, когда подозреваемый адрес впервые полез в админку: `grep '10.40.2.15' ... | grep admin`.",
                "Обратите внимание на коды ответа: 401 — неудачный вход, 302 — успешный, дальше — действия внутри."],
     "task": "Запишите в ~/det_time.txt время (ЧЧ:ММ:СС) первого обращения 10.40.2.15 к /admin.",
     "cmd_hint": "grep '10.40.2.15' ~/detective/library_access.log | grep ' /admin' | head -1",
     "check": 'grep -q "15:12:40" "$HOME/det_time.txt" 2>/dev/null',
     "ok": "Верно: 15:12:40. Через 18 секунд — успешный вход (302), в 15:14:30 удалён читатель.",
     "fail": "Время не совпадает. Осторожно: /catalog?q=admin — это просто поиск по каталогу, а нужен путь /admin."},
    {"id": "det-dhcp", "cat": "detective", "title": "3. IP → компьютер (DHCP)", "points": 15,
     "theory": ["DHCP-сервер раздаёт адреса компьютерам и пишет, кому и когда выдал. Это журнал СВОЕЙ сети — он есть у админа.",
                "Ловушка: один IP за день побывал у разных машин. Нужна последняя выдача ДО времени атаки (15:12).",
                "`grep 10.40.2.15 ~/detective/dhcp.log` — и сравните время."],
     "task": "Определите, какому компьютеру принадлежал 10.40.2.15 в 15:12, и запишите имя в ~/det_host.txt.",
     "cmd_hint": "grep '10.40.2.15' ~/detective/dhcp.log",
     "check": 'grep -qi "LAB-PC-09" "$HOME/det_host.txt" 2>/dev/null && ! grep -qiE "LAB-PC-0?3|LAB-PC-11" "$HOME/det_host.txt"',
     "ok": "Верно: с 14:50 адрес был у LAB-PC-09. LAB-PC-03 держал его утром, LAB-PC-11 — уже после.",
     "fail": "Не тот компьютер. Смотрите, кому адрес выдан последним ДО 15:12."},
    {"id": "det-who", "cat": "detective", "title": "4. Компьютер → учётная запись", "points": 20,
     "theory": ["Последний шаг: кто сидел за компьютером в момент атаки. Журнал входов (logon/logoff) показывает интервалы.",
                "Ловушка: за одним ПК за день бывает несколько человек. Нужен тот, чей интервал logon–logoff накрывает 15:12–15:14.",
                "Вывод — гипотеза для разговора, а не приговор: учётку могли украсть. Поэтому проверяют ещё камеры, журнал кабинета и т.д."],
     "task": "Запишите в ~/det_user.txt учётную запись, работавшую на LAB-PC-09 во время атаки.",
     "cmd_hint": "grep 'LAB-PC-09' ~/detective/logons.csv",
     "check": 'grep -q "student_r5" "$HOME/det_user.txt" 2>/dev/null && ! grep -q "student_a1" "$HOME/det_user.txt"',
     "ok": "Дело раскрыто: 15:12 → 10.40.2.15 → LAB-PC-09 → student_r5. student_a1 вышел в 15:05, до атаки.",
     "fail": "Не та учётная запись. Сравните интервалы logon/logoff со временем атаки."},
    {"id": "det-law", "cat": "detective", "title": "5. Где проходит граница", "points": 10,
     "theory": ["Внутри своей сети админ видит DHCP, журналы входов и сопоставляет их — это его работа.",
                "Внешний IP из интернета принадлежит провайдеру. Кто им пользовался, знает только провайдер, и выдаёт это лишь по официальному запросу (полиция, суд).",
                "«Пробивать» людей самому через сомнительные сервисы — незаконно и часто ошибочно (NAT, VPN, мобильные сети)."],
     "task": "Ответьте на вопрос.",
     "quiz": {"q": "Атака пришла с внешнего IP провайдера. Как законно узнать, кто за ним стоит?",
              "options": ["Найти «пробив» по IP в интернете", "Собрать логи и подать заявление — провайдер ответит на запрос правоохранительных органов",
                          "Атаковать этот IP в ответ", "Опубликовать IP в соцсетях"],
              "answer": 1},
     "ok": "Верно: сохраняете улики, подаёте заявление, а связь IP с человеком устанавливают по официальному запросу.",
     "fail": "Нет. Самодеятельность незаконна и ненадёжна — только официальный запрос через правоохранительные органы."},
    # ---------------- Linux ----------------
    {"id": "linux-perms", "cat": "linux", "title": "Права доступа к файлам", "points": 10,
     "theory": ["Права файла в Linux — это три группы: владелец, группа, остальные. Читается `rwx`.",
                "Числом: r=4, w=2, x=1. `chmod 600 file` — владельцу чтение+запись, остальным ничего.",
                "Секреты (ключи, пароли, конфиги) должны быть `600`, иначе их прочитают другие."],
     "task": "Создайте файл ~/secret.txt и поставьте ему права 600.",
     "cmd_hint": "touch ~/secret.txt && chmod 600 ~/secret.txt",
     "check": 'test "$(stat -c %a "$HOME/secret.txt" 2>/dev/null)" = "600"',
     "ok": "Верно: файл теперь доступен только владельцу (600).",
     "fail": "Пока не 600. Подсказка: chmod 600 ~/secret.txt"},
    {"id": "linux-find", "cat": "linux", "title": "Поиск опасных файлов", "points": 10,
     "theory": ["Файлы, доступные на запись всем (`-rw-rw-rw-`, права …2 для «остальных»), — дыра: их может подменить любой.",
                "Ищут их командой `find`: `find <путь> -perm -002 -type f`.",
                "В каталоге ~/lab лежит такой файл. Найдите его."],
     "task": "Найдите в ~/lab файл, доступный на запись всем, и запишите его путь в ~/answer_perms.txt.",
     "cmd_hint": "find ~/lab -perm -002 -type f > ~/answer_perms.txt; cat ~/answer_perms.txt",
     "check": 'grep -q "lab/leak.conf" "$HOME/answer_perms.txt" 2>/dev/null',
     "ok": "Верно: leak.conf был доступен на запись всем — такие файлы надо чинить (chmod o-w).",
     "fail": "Файл не найден в ответе. Используйте find ~/lab -perm -002 -type f"},
    {"id": "linux-logs", "cat": "linux", "title": "Журналы: найти атаку", "points": 15,
     "theory": ["Неудачные входы по SSH пишутся как `Failed password`. Много подряд с одного IP — это перебор (bruteforce).",
                "Считать строки удобно через `grep -c`: `grep -c 'Failed password' файл`.",
                "В ~/logs/auth.log есть следы перебора. Посчитайте неудачные входы."],
     "task": "Посчитайте число строк «Failed password» в ~/logs/auth.log и запишите только число в ~/fails.txt.",
     "cmd_hint": "grep -c 'Failed password' ~/logs/auth.log > ~/fails.txt; cat ~/fails.txt",
     "check": f'test "$(tr -dc 0-9 < "$HOME/fails.txt" 2>/dev/null)" = "{FAILS}"',
     "ok": "Верно! Это был перебор пароля с одного адреса — повод заблокировать IP и включить fail2ban.",
     "fail": "Число не сходится. grep -c 'Failed password' ~/logs/auth.log"},
    {"id": "linux-backup", "cat": "linux", "title": "Скрипт резервной копии", "points": 15,
     "theory": ["Бэкап-скрипт на bash: `tar -czf архив.tar.gz каталог`.",
                "Скрипт делают исполняемым (`chmod +x`) и запускают по расписанию (cron).",
                "Напишите скрипт, который архивирует папку ~/lab."],
     "task": "Создайте ~/backup.sh, который упаковывает ~/lab в ~/backup.tar.gz, и запустите его.",
     "cmd_hint": "printf '#!/bin/bash\\ntar -czf ~/backup.tar.gz -C ~ lab\\n' > ~/backup.sh; bash ~/backup.sh",
     "check": 'tar tzf "$HOME/backup.tar.gz" >/dev/null 2>&1 && test -f "$HOME/backup.sh"',
     "ok": "Верно: получился рабочий архив. Осталось поставить его в cron.",
     "fail": "Архив не читается. Проверьте, что backup.sh создаёт ~/backup.tar.gz через tar -czf."},
    # ---------------- Crypto ----------------
    {"id": "crypto-hash", "cat": "crypto", "title": "Хеш пароля", "points": 10,
     "theory": ["Пароли не хранят в открытом виде — хранят их хеш. Современный хеш в Linux начинается с `$6$` (SHA-512).",
                "Сгенерировать: `openssl passwd -6 'пароль'`.",
                "Хеш нельзя «расшифровать», но слабый пароль подберут по словарю."],
     "task": "Сгенерируйте SHA-512 хеш любого пароля и запишите его в ~/hash.txt.",
     "cmd_hint": "openssl passwd -6 'S3cret!' > ~/hash.txt; cat ~/hash.txt",
     "check": 'grep -q "^[$]6[$]" "$HOME/hash.txt" 2>/dev/null',
     "ok": "Верно: это соль+хеш SHA-512. Так пароли и должны лежать в /etc/shadow.",
     "fail": "Нужен хеш, начинающийся с $6$. openssl passwd -6 'пароль' > ~/hash.txt"},
    {"id": "crypto-enc", "cat": "crypto", "title": "Шифрование файла", "points": 15,
     "theory": ["Чувствительный файл перед хранением/передачей шифруют. OpenSSL: `openssl enc -aes-256-cbc -pbkdf2`.",
                "Шифрование: `-in файл -out файл.enc -k пароль`. Расшифровка: добавить `-d`.",
                "Без пароля зашифрованный файл бесполезен для чужого."],
     "task": "Зашифруйте ~/secret.txt в ~/secret.enc алгоритмом AES-256 (пароль придумайте сами).",
     "cmd_hint": "openssl enc -aes-256-cbc -pbkdf2 -in ~/secret.txt -out ~/secret.enc -k 'labpass'",
     "check": 'test -s "$HOME/secret.enc" && head -c 8 "$HOME/secret.enc" | grep -q "Salted__"',
     "ok": "Верно: файл зашифрован (видно сигнатуру Salted__). Теперь он защищён паролем.",
     "fail": "Файл не похож на зашифрованный. openssl enc -aes-256-cbc -pbkdf2 -in ~/secret.txt -out ~/secret.enc -k 'labpass'"},
    {"id": "crypto-ssh", "cat": "crypto", "title": "SSH-ключи вместо паролей", "points": 15,
     "theory": ["Вход по ключу безопаснее пароля: приватный ключ у вас, публичный — на сервере.",
                "Создать пару: `ssh-keygen -t ed25519 -f ~/id_demo -N ''` (-N '' — без пароля на ключ, для учёбы).",
                "Приватный ключ (`id_demo`) держат в секрете с правами 600."],
     "task": "Создайте пару SSH-ключей ed25519 в файлах ~/id_demo и ~/id_demo.pub.",
     "cmd_hint": "ssh-keygen -t ed25519 -f ~/id_demo -N ''",
     "check": 'test -f "$HOME/id_demo" && ssh-keygen -l -f "$HOME/id_demo.pub" >/dev/null 2>&1',
     "ok": "Верно: пара ключей создана. Публичный кладут в ~/.ssh/authorized_keys на сервере.",
     "fail": "Ключи не найдены. ssh-keygen -t ed25519 -f ~/id_demo -N ''"},
    # ---------------- Net ----------------
    {"id": "net-scan", "cat": "net", "title": "Разведка: сканирование портов", "points": 15,
     "theory": ["Первый шаг атаки и аудита — узнать открытые порты цели. Инструмент: `nmap`.",
                "`nmap -sT <цель>` — TCP-скан; `-sV` добавляет версии служб.",
                "Сканируйте ТОЛЬКО учебные цели в сети лаборатории."],
     "task": "Просканируйте локальный адрес 127.0.0.1 и сохраните вывод nmap в ~/scan.txt.",
     "cmd_hint": "nmap -sT 127.0.0.1 > ~/scan.txt; cat ~/scan.txt",
     "check": 'grep -qiE "nmap|PORT|scan report" "$HOME/scan.txt" 2>/dev/null',
     "ok": "Верно: это вывод nmap. Так же сканируют web-01/hospital в лаборатории.",
     "fail": "В файле нет вывода nmap. nmap -sT 127.0.0.1 > ~/scan.txt"},
    # ---------------- Quiz-only (root topics) ----------------
    {"id": "linux-users", "cat": "linux", "title": "Пользователи и sudo (теория)", "points": 10,
     "theory": ["Каждый процесс работает от пользователя. root (uid 0) может всё — поэтому под ним не работают постоянно.",
                "Отдельным людям дают права точечно через `sudo`. Служебным аккаунтам отключают вход: shell `/usr/sbin/nologin`.",
                "Принцип наименьших привилегий: у каждого ровно столько прав, сколько нужно."],
     "task": "Ответьте на вопрос (это root-операция, поэтому проверяем теорией).",
     "quiz": {"q": "Как безопаснее дать сотруднику право на отдельную админ-команду?",
              "options": ["Дать пароль root", "Добавить в sudoers нужную команду через sudo",
                          "Сделать его uid = 0", "Отключить пароль root"],
              "answer": 1},
     "ok": "Верно: точечный sudo — наименьшие привилегии.", "fail": "Нет. Правильный путь — sudo на нужную команду."},
    {"id": "blue-firewall", "cat": "blue", "title": "Файрвол: закрыть лишнее (теория)", "points": 10,
     "theory": ["Файрвол пропускает только нужные порты. Остальное закрыто по умолчанию (default deny).",
                "В Linux это `ufw` или `iptables`/`nftables`. Пример: `ufw default deny incoming`, затем разрешить 443.",
                "Чем меньше открытых портов — тем меньше поверхность атаки."],
     "task": "Ответьте на вопрос.",
     "quiz": {"q": "Какая политика файрвола безопаснее по умолчанию?",
              "options": ["Разрешить всё, запрещать по списку", "Запретить всё, разрешать только нужное",
                          "Открыть все порты выше 1024", "Отключить файрвол ради скорости"],
              "answer": 1},
     "ok": "Верно: default deny — разрешаем только необходимое.", "fail": "Нет. Безопаснее запретить всё, кроме нужного."},
]
LESSON_BY_ID = {l["id"]: l for l in LESSONS}


def _public(l: dict) -> dict:
    out = {k: l[k] for k in ("id", "cat", "title", "points", "theory", "task") if k in l}
    out["kind"] = "quiz" if "quiz" in l else "terminal"
    if "quiz" in l:
        out["quiz"] = {"q": l["quiz"]["q"], "options": l["quiz"]["options"]}  # answer hidden
    else:
        out["cmd_hint"] = l.get("cmd_hint", "")
    return out


@router.get("/categories")
def categories():
    counts: dict[str, int] = {}
    for l in LESSONS:
        counts[l["cat"]] = counts.get(l["cat"], 0) + 1
    return {"categories": [c | {"lessons": counts.get(c["id"], 0)} for c in CATEGORIES]}


@router.get("/list")
def lessons(cat: str | None = None):
    return {"lessons": [_public(l) for l in LESSONS if not cat or l["cat"] == cat]}


@router.get("/lesson/{lid}")
def lesson(lid: str):
    l = LESSON_BY_ID.get(lid)
    if not l:
        return JSONResponse({"error": "Урок не найден"}, status_code=404)
    return _public(l)


@router.post("/check/{lid}")
def check(lid: str):
    l = LESSON_BY_ID.get(lid)
    if not l or "check" not in l:
        return JSONResponse({"error": "Для этого урока нет проверки в терминале"}, status_code=400)
    try:
        # on Windows (local mode) "bash" could resolve to the WSL launcher in System32 - use Git Bash explicitly
        bash = os.environ.get("TERM_SHELL", "bash") if os.name == "nt" else "bash"
        r = subprocess.run([bash, "-lc", l["check"]], cwd=str(HOME), timeout=15,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           env={**os.environ, "HOME": str(HOME)})
        passed = r.returncode == 0
    except Exception as e:
        return JSONResponse({"error": f"Проверка не выполнилась: {e}"}, status_code=500)
    return {"id": lid, "passed": passed, "points": l["points"] if passed else 0,
            "message": l["ok"] if passed else l["fail"]}


@router.post("/quiz/{lid}")
async def quiz(lid: str, request: Request):
    l = LESSON_BY_ID.get(lid)
    if not l or "quiz" not in l:
        return JSONResponse({"error": "У этого урока нет теста"}, status_code=400)
    body = await request.json()
    passed = int(body.get("answer", -1)) == l["quiz"]["answer"]
    return {"id": lid, "passed": passed, "points": l["points"] if passed else 0,
            "message": l["ok"] if passed else l["fail"]}
