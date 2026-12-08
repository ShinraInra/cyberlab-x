"""SOC Investigation engine — multi-stage, multi-system incident investigations.

The player is a SOC / DFIR analyst. A mission is a synthetic dataset of
interconnected events from several sources (SIEM, auth, EDR, DNS, firewall,
mail, health, IAM, ITSM, VPN). Hidden ground truth links some events to attack
stages; the rest is normal activity and deliberately misleading alerts with
benign explanations elsewhere in the data.

The engine never tells the player which event matters. The player:
  * searches and filters events, opens details, pivots by host / user / IP /
    domain / time window to DISCOVER relationships;
  * builds an evidence chain (event -> attack stage, optional ATT&CK technique);
  * marks false positives, sets severity, writes notes;
  * takes response actions with deterministic consequences (wrong isolation
    takes down business services, delay lets the incident escalate, wiping a
    host before collecting triage destroys evidence);
  * submits a report and gets a professional, evidence-based debrief.

Difficulty changes the investigation itself (stages, data volume, decoys,
clock skew, telemetry gaps, a competing hypothesis, time limit), not the text.

Everything is synthetic and lives in this process: no real malware, no
network actions. ATT&CK IDs are reference labels for teaching, not proof.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import threading
import time
from datetime import datetime, timedelta
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

HOME = Path(os.environ.get("TERM_WORKDIR", os.path.expanduser("~")))
DATA_DIR = HOME / ".investigations"
CASE_FILE = DATA_DIR / "case.json"
HISTORY = DATA_DIR / "history.json"
TIME_SCALE = float(os.environ.get("INV_TIME_SCALE", "1"))   # tests speed up escalation
router = APIRouter(prefix="/inv", tags=["investigate"])
_lock = threading.Lock()

LEVELS = ["beginner", "intermediate", "advanced", "expert"]
LEVEL_RU = {"beginner": "Новичок", "intermediate": "Средний", "advanced": "Продвинутый", "expert": "Эксперт"}

STAGES = [
    ("IA", "Initial Access", "Первичный доступ"),
    ("EX", "Execution", "Выполнение"),
    ("PE", "Persistence", "Закрепление"),
    ("PR", "Privilege misconfiguration", "Избыточные привилегии"),
    ("DI", "Discovery", "Разведка внутри сети"),
    ("LM", "Lateral Movement", "Перемещение по сети"),
    ("CO", "Collection", "Сбор данных"),
    ("EF", "Exfiltration", "Вывод данных"),
    ("IM", "Impact", "Воздействие"),
]
STAGE_IDS = [s[0] for s in STAGES]

# ATT&CK reference for each stage of this scenario (teaching labels, not proof)
MITRE = {
    "IA": {"tactic": "Initial Access (TA0001)", "technique": "Phishing: Spearphishing Attachment", "id": "T1566.001",
           "detect": "Шлюз почты: вложения с макросами от недавно зарегистрированных доменов.",
           "respond": "Удалить письмо у всех получателей, заблокировать домен отправителя, сбросить пароль получателя."},
    "EX": {"tactic": "Execution (TA0002)", "technique": "Command and Scripting Interpreter: PowerShell", "id": "T1059.001",
           "detect": "EDR: офисное приложение порождает powershell с -enc / -w hidden.",
           "respond": "Изолировать хост, собрать триаж, заблокировать C2-домен и IP."},
    "PE": {"tactic": "Persistence (TA0003)", "technique": "Scheduled Task/Job: Scheduled Task", "id": "T1053.005",
           "detect": "Создание задач планировщика, запускающих скрипты из пользовательских папок.",
           "respond": "Снять триаж, затем переустановить хост; задача удаляется вместе с образом."},
    "PR": {"tactic": "Privilege Escalation / Credential Access", "technique": "Valid Accounts: Domain Accounts; Unsecured Credentials: Credentials In Files",
           "id": "T1078.002 / T1552.001",
           "detect": "Сервисная учётка входит с рабочей станции; пароль в открытом виде в скрипте на общем ресурсе.",
           "respond": "Отключить учётку, убрать из Domain Admins, сменить пароль, удалить пароль из скрипта."},
    "DI": {"tactic": "Discovery (TA0007)", "technique": "Account Discovery: Domain Account / Remote System Discovery", "id": "T1087.002 / T1018",
           "detect": "net group \"Domain Admins\" /domain, nltest /dclist с пользовательской станции.",
           "respond": "Сверить с заявками администраторов; несанкционированное — к инциденту."},
    "LM": {"tactic": "Lateral Movement (TA0008)", "technique": "Remote Services: SMB/Windows Admin Shares", "id": "T1021.002",
           "detect": "Сетевой вход (logon type 3) на серверы с рабочей станции, нетипичный для учётки.",
           "respond": "Изолировать затронутые серверы, отключить учётку, ограничить SMB между сегментами."},
    "CO": {"tactic": "Collection (TA0009)", "technique": "Archive Collected Data: Archive via Utility", "id": "T1560.001",
           "detect": "Архиватор с паролем, упаковывающий каталоги с конфиденциальными данными в C:\\PerfLogs.",
           "respond": "Определить состав архива, оценить объём утечки, сохранить архив как улику."},
    "EF": {"tactic": "Exfiltration (TA0010)", "technique": "Exfiltration Over Web Service / Alternative Protocol", "id": "T1567 / T1048",
           "detect": "Файрвол: большой исходящий объём с сервера на неизвестный внешний адрес.",
           "respond": "Заблокировать IP и домен, оценить объём, уведомить ответственных (ПДн, регулятор)."},
    "IM": {"tactic": "Impact (TA0040)", "technique": "Service Stop", "id": "T1489",
           "detect": "Остановка критичной службы удалённо под привилегированной учёткой; health-check сервиса падает.",
           "respond": "Сначала отрезать доступ противника, затем восстановить службу и проверить работоспособность."},
}

ROOT_CAUSES = {
    "phish": "Фишинговое письмо с макросом, запущенное сотрудником",
    "phish_priv": "Фишинг + сервисная учётка с избыточными правами и паролем в открытом виде",
    "vpn": "Взлом VPN-учётки (невозможное перемещение)",
    "insider": "Действия администратора / инсайдера",
    "scanner": "Атака со стороны сканера уязвимостей",
}
RECOMMENDATIONS = {
    "macro": ("Блокировать макросы в документах из интернета", True),
    "mail": ("Фильтрация вложений и песочница на почтовом шлюзе", True),
    "svcda": ("Убрать сервисные учётки из Domain Admins, внедрить LAPS/gMSA", True),
    "secrets": ("Убрать пароли из скриптов, хранилище секретов", True),
    "egress": ("Ограничить исходящий трафик серверов (egress filtering)", True),
    "edr": ("Обеспечить непрерывное покрытие EDR, алерт на потерю агента", True),
    "ntp": ("Синхронизация времени (NTP) на всех серверах", True),
    "segm": ("Сегментация сети: запрет SMB рабочие станции → серверы", True),
    "mfa": ("MFA для удалённого доступа и привилегированных учёток", True),
    "vpnoff": ("Отключить корпоративный VPN", False),
    "scanoff": ("Отключить сканер уязвимостей", False),
    "av": ("Сменить антивирус на всех ПК", False),
}

# --------------------------------------------------------------------------- Mission A: Operation Blackout
HOSTS_A = {
    "WS-FIN-03": ("10.20.3.33", "Рабочая станция финансового отдела (Windows)"),
    "WS-HR-01": ("10.20.3.41", "Рабочая станция отдела кадров (Windows)"),
    "WS-MKT-02": ("10.20.3.52", "Рабочая станция маркетинга (Windows)"),
    "IT-ADM-01": ("10.20.1.10", "Станция администратора (Windows)"),
    "FS-02": ("10.20.2.12", "Файловый сервер: финансы, IT-скрипты"),
    "DB-01": ("10.20.2.21", "СУБД ERP (MSSQL)"),
    "APP-ERP-01": ("10.20.2.30", "Сервер приложения ERP"),
    "MAIL-01": ("10.20.2.40", "Почтовый сервер / шлюз"),
    "DC-01": ("10.20.1.5", "Контроллер домена"),
    "BACKUP-01": ("10.20.2.50", "Сервер резервного копирования"),
    "SCAN-01": ("10.20.9.5", "Сканер уязвимостей (плановые проверки)"),
}
ACCOUNTS_A = {
    "k.morozova": "Бухгалтер, WS-FIN-03", "a.petrov": "Менеджер по продажам (командировки)",
    "m.ivanova": "Маркетолог, WS-MKT-02", "o.belova": "Специалист отдела кадров, WS-HR-01",
    "d.sokolov": "Системный администратор, IT-ADM-01", "svc_backup": "Сервисная учётка резервного копирования",
    "svc_erp": "Сервисная учётка ERP", "administrator": "Встроенный администратор домена",
}
SERVICES_A = {  # service -> hosts/accounts it depends on, weight (₽/min when down)
    "ERP": {"hosts": ["DB-01", "APP-ERP-01"], "accounts": ["svc_erp"], "weight": 12000},
    "Авторизация": {"hosts": ["DC-01"], "accounts": [], "weight": 20000},
    "Почта": {"hosts": ["MAIL-01"], "accounts": [], "weight": 4000},
    "Файловые ресурсы": {"hosts": ["FS-02"], "accounts": [], "weight": 5000},
    "Облачное хранилище маркетинга": {"hosts": [], "accounts": [], "iocs": ["storage.nordwave-cloud.example"], "weight": 1500},
    "Резервное копирование": {"hosts": ["BACKUP-01"], "accounts": [], "weight": 1000},
}
DAY = datetime(2026, 12, 5)
LEVEL_CFG = {
    "beginner": {"stages": ["IA", "EX", "CO", "EF"], "noise": 60, "decoys": ["scan"], "skew": False, "gap": False,
                 "rival": False, "limit": None, "par": 15, "esc": 20, "severity": "high", "explain": True},
    "intermediate": {"stages": ["IA", "EX", "DI", "LM", "CO", "EF"], "noise": 220, "decoys": ["scan", "travel"],
                     "skew": False, "gap": False, "rival": False, "limit": None, "par": 25, "esc": 15, "severity": "high", "explain": False},
    "advanced": {"stages": ["IA", "EX", "PE", "PR", "DI", "LM", "CO", "EF", "IM"], "noise": 600,
                 "decoys": ["scan", "travel", "eicar", "upload"], "skew": True, "gap": False, "rival": False,
                 "limit": None, "par": 35, "esc": 12, "severity": "critical", "explain": False},
    "expert": {"stages": ["IA", "EX", "PE", "PR", "DI", "LM", "CO", "EF", "IM"], "noise": 1200,
               "decoys": ["scan", "travel", "eicar", "upload"], "skew": True, "gap": True, "rival": True,
               "limit": 30, "par": 25, "esc": 8, "severity": "critical", "explain": False},
}
SKEW = 432  # FS-02 clock is 7m12s fast in advanced/expert


def _t(hms: str) -> datetime:
    h, m, s = (int(x) for x in hms.split(":"))
    return DAY + timedelta(hours=h, minutes=m, seconds=s)


def _gen_blackout(level: str) -> dict:
    cfg = LEVEL_CFG[level]
    st = set(cfg["stages"])
    adv = "PR" in st                    # lateral via svc_backup, impact present
    lateral = "LM" in st
    rnd = random.Random(f"blackout:{level}")
    ev: list[dict] = []

    def add(ts, source, host, summary, *, user="", src="", dst="", level_="", stage=None, decoy=None, ctx=None, **details):
        if host == "FS-02" and cfg["skew"] and source in ("EDR", "AUTH-HOST"):
            ts = ts + timedelta(seconds=SKEW)
        e = {"ts": ts, "source": source, "host": host, "user": user, "src": src, "dst": dst,
             "level": level_, "summary": summary, "details": details, "_stage": stage, "_decoy": decoy, "_ctx": ctx}
        ev.append(e)
        return e

    W, F = HOSTS_A["WS-FIN-03"][0], HOSTS_A["FS-02"][0]
    collector = "FS-02" if lateral else "WS-FIN-03"
    exfil_host = collector
    exfil_ip = HOSTS_A[exfil_host][0]
    acct_lm = "svc_backup" if adv else "k.morozova"

    # ---------------- attack chain (ground truth)
    add(_t("00:47:12"), "MAIL", "MAIL-01", "Письмо доставлено: «Счёт за 4 квартал — срочно» с вложением invoice_Q4.xlsm",
        user="k.morozova", src="billing@nordwave-invoices.example", stage="IA",
        sender_domain_age="3 дня", attachment="invoice_Q4.xlsm (макросы: да)", spf="softfail")
    add(_t("00:47:15"), "SIEM", "MAIL-01", "Алерт: документ с макросами от внешнего отправителя", user="k.morozova",
        level_="low", src="billing@nordwave-invoices.example", stage="IA", rule="MAIL-MACRO-EXT")
    add(_t("01:03:40"), "EDR", "WS-FIN-03", "EXCEL.EXE запустил powershell.exe -nop -w hidden -enc JABjAD0ATgBlAHcA…",
        user="k.morozova", stage="EX", parent="EXCEL.EXE", process="powershell.exe", cmdline_len=1840)
    add(_t("01:03:52"), "DNS", "WS-FIN-03", "Запрос cdn-telemetry-sync.example → 198.51.100.40", user="k.morozova",
        src=W, dst="cdn-telemetry-sync.example", stage="EX", answer="198.51.100.40", domain_age="5 дней")
    for i, hms in enumerate(["01:04:05", "01:09:05", "01:14:06", "01:19:05", "01:24:07"]):
        add(_t(hms), "FIREWALL", "FW-01", "Разрешено: исходящее соединение 443/tcp", src=W, dst="198.51.100.40:443",
            stage="EX", bytes_out=1400 + i * 3, bytes_in=820, interval="~300 c (периодично)")
    if "PE" in st:
        add(_t("01:06:30"), "EDR", "WS-FIN-03",
            'schtasks.exe /create /tn "OneDriveSyncHelper" /tr "powershell -w hidden -f C:\\Users\\Public\\sync.ps1" /sc onlogon',
            user="k.morozova", stage="PE", process="schtasks.exe", parent="powershell.exe")
    if "DI" in st:
        add(_t("01:21:10"), "EDR", "WS-FIN-03", 'net.exe group "Domain Admins" /domain', user="k.morozova",
            stage="DI", process="net.exe", parent="powershell.exe")
        add(_t("01:21:40"), "EDR", "WS-FIN-03", "nltest.exe /dclist:nordwave.local", user="k.morozova",
            stage="DI", process="nltest.exe", parent="powershell.exe")
    if adv:
        add(_t("00:00:05"), "IAM", "DC-01", "Ежедневный отчёт: члены группы Domain Admins — administrator, d.sokolov, svc_backup",
            stage="PR", group="Domain Admins", members="administrator, d.sokolov, svc_backup")
        add(_t("01:30:22"), "EDR", "WS-FIN-03",
            "powershell: Select-String -Pattern password \\\\FS-02\\IT\\scripts\\backup.ps1 → найдено: $pass = \"Bkp#2024!\"",
            user="k.morozova", stage="PR", process="powershell.exe", file="\\\\FS-02\\IT\\scripts\\backup.ps1 (доступен: Все)")
        add(_t("01:34:05"), "AUTH", "DC-01", "Kerberos TGT выдан svc_backup, источник 10.20.3.33 (WS-FIN-03)",
            user="svc_backup", src=W, stage="PR", event_id=4768, usual_source="10.20.2.50 (BACKUP-01)")
    if lateral:
        add(_t("01:41:29"), "FIREWALL", "FW-01", "Разрешено: 445/tcp (SMB) внутренний", src=W, dst=F + ":445", stage="LM")
        add(_t("01:41:30"), "AUTH-HOST", "FS-02", f"Сетевой вход (logon type 3) {acct_lm} с 10.20.3.33",
            user=acct_lm, src=W, stage="LM", event_id=4624, logon_type=3)
    add(_t("01:58:00"), "EDR", collector,
        "7z.exe a -p**** C:\\PerfLogs\\q4_fin.7z D:\\Finance\\Reports\\* D:\\Finance\\Payroll\\*" if lateral else
        "7z.exe a -p**** C:\\Users\\Public\\q4_fin.7z \\\\FS-02\\Finance\\Reports\\* \\\\FS-02\\Finance\\Payroll\\*",
        user=acct_lm if lateral else "k.morozova", stage="CO", process="7z.exe", archive_size="1.79 GB", files=2318)
    add(_t("02:10:50"), "DNS", exfil_host, "Запрос files-drop-share.example → 203.0.113.88", src=exfil_ip,
        dst="files-drop-share.example", stage="EF", answer="203.0.113.88", domain_age="2 дня")
    add(_t("02:11:00"), "FIREWALL", "FW-01", "Разрешено: исходящее 443/tcp, передано 1.84 GB за 25 мин", src=exfil_ip,
        dst="203.0.113.88:443", stage="EF", bytes_out=1975684096, duration="25 мин")
    add(_t("02:12:00"), "SIEM", "FW-01", f"Алерт: аномальный исходящий объём с {exfil_host}", level_="medium",
        src=exfil_ip, dst="203.0.113.88", stage="EF", rule="NET-EGRESS-VOLUME")
    if "IM" in st:
        add(_t("02:52:10"), "AUTH-HOST", "DB-01", "Сетевой вход (logon type 3) svc_backup с 10.20.2.12 (FS-02)",
            user="svc_backup", src=F, stage="IM", event_id=4624, logon_type=3)
        if not cfg["gap"]:
            add(_t("02:52:40"), "EDR", "DB-01", "sc.exe stop MSSQLSERVER (удалённо)", user="svc_backup", stage="IM",
                process="sc.exe", service="MSSQLSERVER")
        add(_t("02:53:00"), "HEALTH", "APP-ERP-01", "ERP-API: нет соединения с БД (DB-01:1433 refused)", stage="IM",
            status="DOWN", check="erp-api /health")
        add(_t("02:53:10"), "SIEM", "DB-01", "Алерт: остановлена критичная служба MSSQLSERVER", level_="high",
            user="svc_backup", stage="IM", rule="SVC-CRIT-STOP")

    # ---------------- decoys (benign, explained by context events)
    if "scan" in cfg["decoys"]:
        add(_t("01:15:00"), "ITSM", "SCAN-01", "Заявка CHG-2291: плановое сканирование уязвимостей 01:00–02:00, исполнитель SCAN-01",
            ctx="scan", ticket="CHG-2291")
        add(_t("01:16:20"), "SIEM", "FW-01", "Алерт: сканирование портов с 10.20.9.5", level_="medium", src="10.20.9.5",
            dst="10.20.2.0/24", decoy="scan", rule="NET-PORTSCAN")
    if "travel" in cfg["decoys"]:
        add(_t("01:27:10"), "VPN", "VPN-GW", "a.petrov подключён через корпоративный VPN, точка выхода Amsterdam (NL)",
            user="a.petrov", ctx="travel", exit_node="ams-1.vpn.nordwave.local")
        add(_t("01:27:40"), "SIEM", "DC-01", "Алерт: невозможное перемещение a.petrov (Москва → Амстердам за 20 мин)",
            level_="high", user="a.petrov", decoy="travel", rule="IDN-IMPOSSIBLE-TRAVEL")
    if "eicar" in cfg["decoys"]:
        add(_t("01:44:00"), "ITSM", "WS-HR-01", "Заявка INC-7781: проверка работы антивируса тестовым файлом EICAR на WS-HR-01",
            ctx="eicar", ticket="INC-7781", user="d.sokolov")
        add(_t("01:45:12"), "SIEM", "WS-HR-01", "Алерт: обнаружено вредоносное ПО EICAR-Test-File", level_="high",
            user="o.belova", decoy="eicar", rule="AV-DETECT")
    if "upload" in cfg["decoys"]:
        add(_t("00:30:00"), "ITSM", "WS-MKT-02", "Справочник: storage.nordwave-cloud.example — корпоративное облако маркетинга (утверждено ИБ)",
            ctx="upload")
        add(_t("02:20:30"), "FIREWALL", "FW-01", "Разрешено: исходящее 443/tcp, передано 2.1 GB", src=HOSTS_A["WS-MKT-02"][0],
            dst="storage.nordwave-cloud.example:443", ctx="upload", bytes_out=2254857830)
        add(_t("02:21:00"), "SIEM", "FW-01", "Алерт: аномальный исходящий объём с WS-MKT-02", level_="medium",
            src=HOSTS_A["WS-MKT-02"][0], dst="storage.nordwave-cloud.example", decoy="upload", rule="NET-EGRESS-VOLUME")
    if cfg["rival"]:
        add(_t("01:50:00"), "ITSM", "IT-ADM-01", "Заявка CHG-2304: аудит групп AD, исполнитель d.sokolov, окно 01:45–02:15",
            ctx="rival", ticket="CHG-2304", user="d.sokolov")
        add(_t("01:52:15"), "EDR", "IT-ADM-01", 'net.exe group "Domain Admins" /domain', user="d.sokolov",
            ctx="rival", process="net.exe", parent="powershell_ise.exe")
        add(_t("01:52:50"), "EDR", "IT-ADM-01", "nltest.exe /dclist:nordwave.local", user="d.sokolov", ctx="rival",
            process="nltest.exe")
        add(_t("01:53:30"), "SIEM", "IT-ADM-01", "Алерт: разведка доменных групп (net group / nltest)", level_="medium",
            user="d.sokolov", decoy="rival", rule="DISC-AD-ENUM")
    if cfg["skew"]:
        add(_t("00:15:00"), "HEALTH", "FS-02", "Мониторинг времени: смещение NTP +432 с (часы FS-02 спешат на 7 мин 12 с)",
            ctx="skew", ntp_offset="+432s")
    if cfg["gap"]:
        add(_t("02:05:00"), "HEALTH", "DB-01", "EDR-агент DB-01: потеря heartbeat (нет телеметрии с 02:05)", ctx="gap", status="AGENT_OFFLINE")
        add(_t("02:58:00"), "HEALTH", "DB-01", "EDR-агент DB-01: heartbeat восстановлен", ctx="gap", status="AGENT_ONLINE")

    # ---------------- normal activity (baseline)
    users_hosts = [("k.morozova", "WS-FIN-03"), ("o.belova", "WS-HR-01"), ("m.ivanova", "WS-MKT-02"), ("d.sokolov", "IT-ADM-01")]
    domains = ["update.microsoft-like.example", "intranet.nordwave.local", "erp.nordwave.local", "mail.nordwave.local",
               "news-portal.example", "storage.nordwave-cloud.example", "crl.trusted-ca.example", "weather-widget.example"]
    benign_procs = ["chrome.exe", "outlook.exe", "teams.exe", "onedrive.exe", "explorer.exe", "excel.exe", "1cv8.exe"]
    for i in range(cfg["noise"]):
        ts = DAY + timedelta(seconds=rnd.randint(0, 4 * 3600))
        u, h = rnd.choice(users_hosts)
        ip = HOSTS_A[h][0]
        k = rnd.random()
        if k < 0.25:
            add(ts, "DNS", h, f"Запрос {(d := rnd.choice(domains))}", user=u, src=ip, dst=d)
        elif k < 0.45:
            dst = rnd.choice(["10.20.2.30:443", "10.20.2.40:993", "10.20.1.5:88", "10.20.2.12:445", "93.184.216.0:443"])
            add(ts, "FIREWALL", "FW-01", "Разрешено: соединение", src=ip, dst=dst, bytes_out=rnd.randint(400, 90000))
        elif k < 0.62:
            add(ts, "AUTH", "DC-01", f"Kerberos TGT выдан {u}, источник {ip}", user=u, src=ip, event_id=4768)
        elif k < 0.78:
            p = rnd.choice(benign_procs)
            add(ts, "EDR", h, f"Запуск процесса {p}", user=u, process=p, parent="explorer.exe")
        elif k < 0.86:
            svc = rnd.choice(["svc_backup", "svc_erp"])
            srcip = "10.20.2.50" if svc == "svc_backup" else "10.20.2.30"
            tgt = rnd.choice(["FS-02", "DB-01"]) if svc == "svc_backup" else "DB-01"
            add(ts, "AUTH-HOST", tgt, f"Сетевой вход (logon type 3) {svc} с {srcip}", user=svc, src=srcip, event_id=4624, logon_type=3)
        elif k < 0.93:
            h2 = rnd.choice(list(HOSTS_A))
            add(ts, "HEALTH", h2, "Проверка состояния: OK", status="OK")
        else:
            add(ts, "MAIL", "MAIL-01", "Письмо доставлено", user=u,
                src=rnd.choice(["noreply@partner-logistics.example", "hr@nordwave.local", "digest@news-portal.example"]))

    ev.sort(key=lambda e: e["ts"])
    rid = random.Random(f"ids:{level}")
    ids = rid.sample(range(10000, 99999), len(ev))
    for e, i in zip(ev, ids):
        e["id"] = f"E{i}"
        e["ts"] = e["ts"].strftime("%Y-%m-%d %H:%M:%S")
    return {"events": ev, "cfg": cfg}


ESCALATION_A = [  # appended when containment is late (deterministic)
    {"key": "exfil2", "after": 1.0, "unless": "exfil_cut",
     "events": [("FIREWALL", "FW-01", "Разрешено: исходящее 443/tcp, передано 0.9 GB (вторая волна: D:\\HR)", "EF")],
     "msg": "Противник продолжил вывод данных: ещё 0.9 GB (кадровые документы)."},
    {"key": "wipe", "after": 2.0, "unless": "access_cut",
     "events": [("EDR", "{collector}", "Массовое удаление файлов D:\\Finance\\Reports\\* (cipher /w)", "IM")],
     "msg": "Противник уничтожает данные на файловом сервере."},
]


# =========================================================================== case state
def _load():
    try:
        return json.loads(CASE_FILE.read_text())
    except Exception:
        return None


def _save(c: dict) -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    t = CASE_FILE.with_suffix(".tmp"); t.write_text(json.dumps(c, ensure_ascii=False)); t.replace(CASE_FILE)


def _history() -> list:
    try:
        return json.loads(HISTORY.read_text())
    except Exception:
        return []


def _pub_event(e: dict, explain: bool = False) -> dict:
    out = {k: e[k] for k in ("id", "ts", "source", "host", "user", "src", "dst", "level", "summary")}
    out["details"] = e["details"]
    if explain:
        out["hint"] = SOURCE_HELP.get(e["source"], "")
    return out


SOURCE_HELP = {
    "SIEM": "Алерт корреляционного правила. Алерт — повод проверить, а не доказательство: ищите подтверждение в первичных логах.",
    "EDR": "Телеметрия агента на хосте: какие процессы запускались, кем и от какого родителя.",
    "AUTH": "Журнал контроллера домена: выдача билетов Kerberos (кто и откуда входит).",
    "AUTH-HOST": "Журнал входов на конкретном сервере (4624, тип 3 = сетевой вход).",
    "DNS": "Какие домены запрашивал хост. Молодые домены — повод присмотреться.",
    "FIREWALL": "Сетевые соединения: откуда, куда, сколько байт.",
    "MAIL": "Почтовый шлюз: кто, кому и с каким вложением.",
    "HEALTH": "Мониторинг состояния серверов и сервисов.",
    "IAM": "Отчёты о правах и группах.",
    "ITSM": "Заявки и справочники IT: объясняют плановые работы.",
    "VPN": "Журнал VPN-шлюза.",
}


def _cfg(c):
    return LEVEL_CFG[c["level"]]


def _elapsed_min(c) -> float:
    return (time.time() - c["started"]) * TIME_SCALE / 60


def _flags(c) -> dict:
    a = c["actions_state"]
    lvl = c["level"]
    adv = "PR" in _cfg(c)["stages"]
    lateral = "LM" in _cfg(c)["stages"]
    entry_iso = "WS-FIN-03" in a["isolated"]
    coll = "FS-02" if lateral else "WS-FIN-03"
    exfil_cut = ("203.0.113.88" in a["blocked"] or "files-drop-share.example" in a["blocked"]) or coll in a["isolated"]
    comp = ["svc_backup", "k.morozova"] if adv else ["k.morozova"]
    acc_cut = all(x in a["disabled"] or x in a["reset"] for x in comp)
    access_cut = (acc_cut and entry_iso) or (entry_iso and coll in a["isolated"])
    return {"exfil_cut": exfil_cut, "access_cut": access_cut, "collector": coll, "entry_iso": entry_iso,
            "compromised": comp, "acc_cut": acc_cut, "adv": adv, "lvl": lvl}


def _services(c) -> dict:
    a = c["actions_state"]
    out = {}
    for name, s in SERVICES_A.items():
        down = any(h in a["isolated"] for h in s["hosts"]) or any(x in a["disabled"] for x in s["accounts"]) \
            or any(i in a["blocked"] for i in s.get("iocs", []))
        if name == "ERP" and c["erp_stopped"] and not a.get("erp_restored"):
            down = True
        out[name] = "DOWN" if down else "OK"
    return out


def _tick(c) -> None:
    if c.get("result"):
        return
    now = time.time()
    dt = (now - c["last_tick"]) * TIME_SCALE / 60
    c["last_tick"] = now
    for name, st in _services(c).items():
        if st == "DOWN":
            c["impact_rub"] += SERVICES_A[name]["weight"] * dt
            c["downtime"][name] = c["downtime"].get(name, 0) + dt
    f = _flags(c)
    esc = _cfg(c)["esc"]
    for e in ESCALATION_A:
        if e["key"] in c["escalated"] or f[e["unless"]]:
            continue
        if _elapsed_min(c) >= esc * e["after"]:
            c["escalated"].append(e["key"])
            last = max(datetime.strptime(x["ts"], "%Y-%m-%d %H:%M:%S") for x in c["events"])
            for j, (src, host, text, stg) in enumerate(e["events"]):
                host = host.format(collector=f["collector"])
                ts = (last + timedelta(minutes=4 + j)).strftime("%Y-%m-%d %H:%M:%S")
                nid = "E" + hashlib.sha1(f"{e['key']}{j}".encode()).hexdigest()[:5].upper()
                c["events"].append({"id": nid, "ts": ts, "source": src, "host": host, "user": "", "src": HOSTS_A.get(host, ("", ""))[0],
                                    "dst": "203.0.113.88:443" if src == "FIREWALL" else "", "level": "", "summary": text,
                                    "details": {"escalation": True}, "_stage": stg, "_decoy": None, "_ctx": None})
            c["log"].append({"t": now, "kind": "escalation", "text": e["msg"]})
    lim = _cfg(c)["limit"]
    if lim and _elapsed_min(c) >= lim:
        _score(c, {}, timeout=True)


# =========================================================================== actions
ACTION_RU = {"isolate": "Изолировать хост", "release": "Вернуть хост в сеть", "triage": "Снять триаж (сохранить улики)",
             "reimage": "Переустановить хост", "disable": "Отключить учётку", "reset": "Сбросить пароль",
             "revoke_admin": "Убрать из Domain Admins", "block": "Заблокировать IOC (IP/домен)",
             "restore_erp": "Восстановить ERP (запустить MSSQL)", "validate": "Проверить восстановление"}


def _act(c, typ: str, target: str) -> str:
    a = c["actions_state"]
    f = _flags(c)
    target = target.strip()
    if typ in ("isolate", "release", "triage", "reimage") and target not in HOSTS_A:
        raise ValueError("Нет такого хоста")
    if typ in ("disable", "reset", "revoke_admin") and target not in ACCOUNTS_A:
        raise ValueError("Нет такой учётной записи")
    if typ == "isolate":
        a["isolated"] = sorted(set(a["isolated"]) | {target}); return f"{target} изолирован от сети."
    if typ == "release":
        a["isolated"] = [h for h in a["isolated"] if h != target]; return f"{target} возвращён в сеть."
    if typ == "triage":
        if target in a["reimaged"]:
            return f"{target} уже переустановлен — улики уничтожены, собирать нечего."
        a["triaged"] = sorted(set(a["triaged"]) | {target}); return f"Триаж {target}: снят образ памяти, журналы, артефакты автозапуска. Хеши записаны."
    if typ == "reimage":
        if target not in a["triaged"]:
            a["evidence_destroyed"] = sorted(set(a["evidence_destroyed"]) | {target})
        a["reimaged"] = sorted(set(a["reimaged"]) | {target})
        return f"{target} переустановлен из эталонного образа." + ("" if target in a["triaged"] else " Внимание: триаж не снимался — улики с хоста потеряны.")
    if typ == "disable":
        a["disabled"] = sorted(set(a["disabled"]) | {target}); return f"Учётная запись {target} отключена."
    if typ == "reset":
        a["reset"] = sorted(set(a["reset"]) | {target}); return f"Пароль {target} сброшен, сессии завершены."
    if typ == "revoke_admin":
        a["revoked"] = sorted(set(a["revoked"]) | {target}); return f"{target} удалён из группы Domain Admins."
    if typ == "block":
        a["blocked"] = sorted(set(a["blocked"]) | {target}); return f"{target} заблокирован на файрволе и DNS."
    if typ == "restore_erp":
        if not c["erp_stopped"]:
            return "ERP работает, восстанавливать нечего."
        if "DB-01" in a["isolated"]:
            return "DB-01 изолирован — ERP не сможет к нему подключиться."
        if f["adv"] and "svc_backup" not in a["disabled"] and "svc_backup" not in a["reset"]:
            c["log"].append({"t": time.time(), "kind": "escalation",
                             "text": "MSSQL запущен, но через минуту снова остановлен под svc_backup: доступ противника не отрезан."})
            a["restore_failed"] = a.get("restore_failed", 0) + 1
            return "Служба запущена… и снова остановлена под svc_backup. Сначала отрежьте доступ противника."
        a["erp_restored"] = True; return "MSSQLSERVER запущен, ERP-API отвечает 200 OK."
    if typ == "validate":
        res = _recovery_checks(c)
        a["validated"] = True
        return "Проверка: " + "; ".join(f"{k} — {'OK' if v else 'НЕТ'}" for k, v in res.items())
    raise ValueError("Неизвестное действие")


def _recovery_checks(c) -> dict:
    a = c["actions_state"]; f = _flags(c); cfg = _cfg(c)
    r = {"Доступ противника отрезан": f["access_cut"] or f["acc_cut"],
         "IOC вывода заблокированы": "203.0.113.88" in a["blocked"] or "files-drop-share.example" in a["blocked"],
         "C2 заблокирован": "198.51.100.40" in a["blocked"] or "cdn-telemetry-sync.example" in a["blocked"],
         "WS-FIN-03 переустановлен": "WS-FIN-03" in a["reimaged"],
         "Пароль k.morozova сброшен": "k.morozova" in a["reset"]}
    if "IM" in cfg["stages"]:
        r["ERP работает"] = bool(a.get("erp_restored")) and "DB-01" not in a["isolated"] and "APP-ERP-01" not in a["isolated"]
    if "PR" in cfg["stages"]:
        r["svc_backup без прав Domain Admins"] = "svc_backup" in a["revoked"]
    if "LM" in cfg["stages"]:
        r["Файловые ресурсы снова доступны"] = "FS-02" not in a["isolated"] and f["acc_cut"]
    return r


# =========================================================================== scoring & report
def _truth(c):
    return {e["id"]: e for e in c["events"]}


def _score(c, rep: dict, timeout: bool = False) -> dict:
    cfg = _cfg(c); a = c["actions_state"]; T = _truth(c); f = _flags(c)
    stages = cfg["stages"]
    ev = c["evidence"]                      # {event_id: {"stage":..,"tech":..,"note":..}}
    true_ids = {i for i, e in T.items() if e["_stage"]}
    decoy_ids = {i for i, e in T.items() if e["_decoy"]}
    # detection
    # a stage counts as detected only if a real event of it is in the chain WITH the right stage label;
    # precision scales the score so that dumping many events into the chain is not rewarded
    covered = {s for s in stages if any(T[i]["_stage"] == s and ev[i]["stage"] == s for i in ev if i in T)}
    irrelevant = [i for i in ev if i in T and not T[i]["_stage"]]
    n_true = sum(1 for i in ev if i in T and T[i]["_stage"])
    prec_ev = n_true / (n_true + len(irrelevant)) if n_true else 0
    det = 14 * len(covered) / len(stages) * prec_ev + (6 * max(0, 1 - 0.34 * len(irrelevant)) if covered else 0)
    # evidence quality
    labelled = [i for i in ev if i in true_ids]
    correct_lbl = [i for i in labelled if ev[i]["stage"] == T[i]["_stage"]]
    eq = (6 * len(correct_lbl) / len(labelled) if labelled else 0) + (0 if a["evidence_destroyed"] or not labelled else 2) + \
         (2 if any(h in a["triaged"] for h in ("WS-FIN-03", f["collector"])) else 0)
    # timeline
    first = min((e for e in T.values() if e["_stage"] == "IA"), key=lambda e: e["ts"])["id"]
    tl = 5 if rep.get("initial") == first else (2 if rep.get("initial") in {i for i, e in T.items() if e["_stage"] == "IA"} else 0)
    tl += 2 * len(covered) / len(stages) if not any(i in decoy_ids for i in ev) else 0
    if cfg["skew"]:
        corr = str(rep.get("time_corrections", "")).replace(" ", "").lower()
        tl += 3 if ("fs-02" in corr and ("432" in corr or "+7" in corr or "7:12" in corr or "7м" in corr)) else 0
    else:
        tl += 3 * len(covered) / len(stages)   # how much of the chain the timeline actually spans
    # classification
    sev = 5 if c.get("severity") == cfg["severity"] else (2 if c.get("severity") in ("high", "critical") else 0)
    fp_marked = set(c["fp"])
    fp_ok = len(fp_marked & decoy_ids)
    fp_bad = len(fp_marked & true_ids)
    cls = sev + (10 * max(0, fp_ok - fp_bad) / len(decoy_ids) if decoy_ids else (10 if not fp_bad else 5))
    # containment
    need = {"Изоляция WS-FIN-03": "WS-FIN-03" in a["isolated"],
            "Блокировка адреса/домена вывода": "203.0.113.88" in a["blocked"] or "files-drop-share.example" in a["blocked"],
            "Блокировка C2": "198.51.100.40" in a["blocked"] or "cdn-telemetry-sync.example" in a["blocked"],
            "Сброс пароля k.morozova": "k.morozova" in a["reset"] or "k.morozova" in a["disabled"]}
    if f["adv"]:
        need["Отключение svc_backup"] = "svc_backup" in a["disabled"] or "svc_backup" in a["reset"]
    if "LM" in stages:
        need["Сдерживание FS-02 (изоляция или отрезанный доступ)"] = "FS-02" in a["isolated"] or f["acc_cut"]
    wrong = []
    for h in a["isolated"]:
        if h in ("DC-01", "MAIL-01", "SCAN-01", "WS-HR-01", "WS-MKT-02", "IT-ADM-01", "BACKUP-01"):
            wrong.append(f"Изолирован {h} — не затронут атакой")
        if h in ("DB-01", "APP-ERP-01") and "IM" not in stages:
            wrong.append(f"Изолирован {h} — не затронут атакой")
    for x in a["disabled"]:
        if x not in ("svc_backup", "k.morozova"):
            wrong.append(f"Отключена учётка {x} — не скомпрометирована")
    for b in a["blocked"]:
        if b in ("storage.nordwave-cloud.example", "10.20.9.5", "93.184.216.0"):
            wrong.append(f"Заблокирован {b} — легитимный ресурс")
    done = sum(need.values())
    cont = 14 * done / len(need) + (6 - min(6, 2 * len(wrong)) if done else 0) - 3 * len(c["escalated"])
    cont = max(0, cont)
    # recovery
    rc = _recovery_checks(c)
    rec = 10 * sum(rc.values()) / len(rc) * (1 if a.get("validated") else 0.7)
    # report
    true_assets = set()
    for e in T.values():
        if e["_stage"]:
            if e["host"] in HOSTS_A:
                true_assets.add(e["host"])
            if e["user"] in ACCOUNTS_A:
                true_assets.add(e["user"])
    true_assets.discard("MAIL-01"); true_assets.discard("DC-01")
    if "IM" not in stages:
        true_assets -= {"DB-01", "APP-ERP-01"}
    claimed = set(rep.get("assets", []))
    tp = len(claimed & true_assets)
    prec = tp / len(claimed) if claimed else 0
    recl = tp / len(true_assets) if true_assets else 0
    f1 = 2 * prec * recl / (prec + recl) if prec + recl else 0
    rc_ok = rep.get("root_cause") == ("phish_priv" if f["adv"] else "phish")
    recs = set(rep.get("recs", []))
    good = {k for k, v in RECOMMENDATIONS.items() if v[1]}
    relevant_good = {"macro", "mail", "egress"} | ({"svcda", "secrets"} if f["adv"] else set()) | \
                    ({"ntp"} if cfg["skew"] else set()) | ({"edr"} if cfg["gap"] else set()) | ({"segm"} if "LM" in stages else set())
    rec_score = max(0, len(recs & relevant_good) / len(relevant_good) - 0.25 * len(recs - good))
    rq = 4 * f1 + (2 if rc_ok else 0) + 2 * rec_score + (1 if len(rep.get("summary", "")) >= 150 else 0) + \
         (1 if len(rep.get("uncertainties", "")) >= 20 else 0)
    # time
    el = _elapsed_min(c); par = cfg["par"]
    tm = 5 if el <= par else max(0, 5 * (1 - (el - par) / (2 * par)))
    if timeout or not covered or not rep.get("summary"):
        tm = 0           # speed only counts for an actual investigation
    parts = {"Точность обнаружения": (det, 20), "Качество улик": (eq, 10), "Хронология": (tl, 10),
             "Классификация": (cls, 15), "Сдерживание": (cont, 20), "Восстановление": (rec, 10),
             "Отчёт": (rq, 10), "Время": (tm, 5)}
    total = round(sum(v for v, _ in parts.values()))
    missed = [s for s in stages if s not in covered]
    feedback = []
    if missed:
        feedback.append("Не найдены улики стадий: " + ", ".join(dict((s[0], s[2]) for s in STAGES)[m] for m in missed) + ".")
    if irrelevant:
        feedback.append(f"В цепочку улик попали {len(irrelevant)} нерелевантных событий (включая ложные тревоги).")
    wrong_lbl = [i for i in labelled if i not in correct_lbl]
    if wrong_lbl:
        feedback.append(f"У {len(wrong_lbl)} улик неверно определена стадия атаки.")
    if fp_bad:
        feedback.append(f"{fp_bad} настоящих событий атаки помечены как ложные срабатывания.")
    miss_fp = decoy_ids - fp_marked
    if miss_fp:
        feedback.append("Не разобраны ложные тревоги: " + ", ".join(T[i]["summary"][:60] for i in miss_fp) + ".")
    for k, v in need.items():
        if not v:
            feedback.append(f"Сдерживание: не выполнено — {k}.")
    feedback += wrong
    if c["escalated"]:
        feedback.append(f"Из-за задержки сдерживания инцидент развился ({len(c['escalated'])} эскалаций).")
    if a["evidence_destroyed"]:
        feedback.append("Хост переустановлен до снятия триажа — улики уничтожены: " + ", ".join(a["evidence_destroyed"]) + ".")
    for k, v in rc.items():
        if not v:
            feedback.append(f"Восстановление: {k} — нет.")
    if not a.get("validated"):
        feedback.append("Восстановление не было проверено (validate).")
    if rep.get("initial") != first:
        feedback.append("Неверно указано первичное событие инцидента.")
    if cfg["skew"] and tl < 10:
        feedback.append("Не учтено смещение часов FS-02 (+7 мин 12 с) — хронология на нём искажена.")
    if not rc_ok:
        feedback.append("Корневая причина определена неверно.")
    if claimed - true_assets:
        feedback.append("В отчёте указаны незатронутые активы: " + ", ".join(sorted(claimed - true_assets)) + ".")
    if true_assets - claimed:
        feedback.append("В отчёте пропущены затронутые активы: " + ", ".join(sorted(true_assets - claimed)) + ".")
    if timeout:
        feedback.insert(0, "Время на расследование истекло — отчёт не был сдан вовремя.")
    result = {"score": total, "parts": {k: [round(v, 1), m] for k, (v, m) in parts.items()}, "feedback": feedback,
              "stages_truth": [{"id": s, "name": dict((x[0], x[2]) for x in STAGES)[s], "found": s in covered,
                                "mitre": MITRE[s],
                                "events": sorted([{"id": i, "ts": e["ts"], "host": e["host"], "summary": e["summary"],
                                                   "found": i in ev} for i, e in T.items() if e["_stage"] == s],
                                                 key=lambda x: x["ts"])} for s in stages],
              "decoys": [{"id": i, "summary": T[i]["summary"], "marked": i in fp_marked} for i in decoy_ids],
              "true_assets": sorted(true_assets), "elapsed_min": round(el, 1), "timeout": timeout,
              "report": _report(c, rep, covered, true_assets), "first_event": first}
    c["result"] = result
    h = _history()
    h.append({"mission": c["mission"], "level": c["level"], "score": total, "t": time.time(), "elapsed": round(el, 1)})
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    HISTORY.write_text(json.dumps(h[-200:], ensure_ascii=False))
    return result


def _report(c, rep, covered, true_assets) -> dict:
    """Assemble the incident report ONLY from the player's claims and collected evidence.
    Nothing is invented: unsupported claims and uncollected stages go to uncertainties."""
    T = _truth(c); a = c["actions_state"]; cfg = _cfg(c)
    name = dict((s[0], s[2]) for s in STAGES)
    evid = sorted(((i, v) for i, v in c["evidence"].items() if i in T), key=lambda x: (STAGE_IDS.index(x[1]["stage"]) if x[1]["stage"] in STAGE_IDS else 99, T[x[0]]["ts"]))
    corr = str(rep.get("time_corrections", ""))
    timeline = []
    for i, v in evid:
        e = T[i]; ts = e["ts"]; note = ""
        if cfg["skew"] and e["host"] == "FS-02" and "fs-02" in corr.lower() and e["source"] in ("EDR", "AUTH-HOST"):
            ts = (datetime.strptime(ts, "%Y-%m-%d %H:%M:%S") - timedelta(seconds=SKEW)).strftime("%Y-%m-%d %H:%M:%S")
            note = " (время скорректировано на −432 с)"
        timeline.append(f"{ts}{note} · [{name.get(v['stage'], v['stage'])}] {e['host']}: {e['summary']} ({i})")
    supported_hosts = {T[i]["host"] for i in c["evidence"] if i in T} | {T[i]["user"] for i in c["evidence"] if i in T}
    unc = [x for x in [rep.get("uncertainties", "").strip()] if x]
    for s in cfg["stages"]:
        if s not in {v["stage"] for v in c["evidence"].values()}:
            unc.append(f"Стадия «{name[s]}» не подтверждена собранными уликами.")
    for asset in rep.get("assets", []):
        if asset not in supported_hosts:
            unc.append(f"Затронутость {asset} заявлена, но не подкреплена уликами в отчёте.")
    if cfg["gap"]:
        unc.append("Телеметрия EDR с DB-01 отсутствует 02:05–02:58; действия на DB-01 восстановлены косвенно (AUTH, HEALTH).")
    acts = [f"{x['clock']} {ACTION_RU.get(x['type'], x['type'])}: {x['target']}" for x in c["actions"]]
    return {
        "Краткое резюме": rep.get("summary", "").strip() or "(не заполнено аналитиком)",
        "Описание инцидента": f"Миссия Operation Blackout, уровень «{LEVEL_RU[c['level']]}». Критичность, назначенная аналитиком: {c.get('severity') or 'не назначена'}.",
        "Первичное обнаружение": (f"{T[rep['initial']]['ts']} · {T[rep['initial']]['summary']} ({rep['initial']})"
                                  if rep.get("initial") in T else "(первичное событие не указано)"),
        "Хронология событий": timeline or ["(улики не собраны)"],
        "Затронутые активы": rep.get("assets", []) or ["(не указаны)"],
        "Собранные улики": [f"{i} · {T[i]['source']} · {T[i]['host']} · стадия: {name.get(v['stage'], v['stage'])}"
                            + (f" · ATT&CK {v['tech']}" if v.get('tech') else "") + (f" · {v['note']}" if v.get('note') else "")
                            for i, v in evid] or ["(нет)"],
        "Оценка корневой причины": ROOT_CAUSES.get(rep.get("root_cause", ""), "(не определена)"),
        "Влияние на бизнес": f"Расчётный убыток от простоя сервисов: {int(c['impact_rub']):,} ₽".replace(",", " ")
                             + (f"; простой: " + ", ".join(f"{k} {v:.0f} мин" for k, v in c["downtime"].items()) if c["downtime"] else "")
                             + (". " + rep.get("impact", "").strip() if rep.get("impact") else ""),
        "Меры сдерживания": [x for x in acts if not x.split(" ", 1)[1].startswith(("Восстановить", "Проверить", "Вернуть", "Переустановить"))] or ["(не выполнялись)"],
        "Меры восстановления": [x for x in acts if x.split(" ", 1)[1].startswith(("Восстановить", "Проверить", "Вернуть", "Переустановить"))] or ["(не выполнялись)"],
        "Рекомендации": [RECOMMENDATIONS[k][0] for k in rep.get("recs", []) if k in RECOMMENDATIONS] or ["(не указаны)"],
        "Остающиеся неопределённости": unc or ["(не указаны)"],
        "Заметки аналитика": c.get("notes", "") or "(нет)",
    }


# =========================================================================== public view
def _public(c) -> dict:
    cfg = _cfg(c)
    return {"mission": c["mission"], "level": c["level"], "level_ru": LEVEL_RU[c["level"]],
            "elapsed_min": round(_elapsed_min(c), 1), "limit": cfg["limit"], "par": cfg["par"],
            "events": [_pub_event(e, cfg["explain"]) for e in c["events"]],
            "hosts": [{"id": h, "ip": v[0], "role": v[1]} for h, v in HOSTS_A.items()],
            "accounts": [{"id": k, "role": v} for k, v in ACCOUNTS_A.items()],
            "services": _services(c), "impact_rub": int(c["impact_rub"]),
            "evidence": c["evidence"], "fp": c["fp"], "severity": c.get("severity"), "notes": c.get("notes", ""),
            "actions": c["actions"], "state": c["actions_state"], "log": c["log"][-30:],
            "stages": [{"id": s[0], "en": s[1], "ru": s[2]} for s in STAGES],
            "mitre_catalog": sorted({v["id"] for v in MITRE.values()}),
            "root_causes": ROOT_CAUSES, "recs": {k: v[0] for k, v in RECOMMENDATIONS.items()},
            "skew_task": cfg["skew"], "result": c.get("result")}


def _err(m, code=400):
    return JSONResponse({"error": m}, status_code=code)


def _with_case(fn):
    with _lock:
        c = _load()
        if not c:
            return _err("Расследование не начато", 409)
        _tick(c)
        try:
            out = fn(c)
        except ValueError as e:
            _save(c)
            return _err(str(e))
        _save(c)
        return out


# =========================================================================== API
MISSIONS = {"blackout": {"title": "Operation Blackout",
                         "brief": "Средняя логистическая компания «Нордвейв» сообщает о необычной активности в инфраструктуре: "
                                  "ночью встала ERP, SIEM шумит алертами. Вы — дежурный аналитик SOC. Определите, что произошло, "
                                  "что затронуто, остановите инцидент, восстановите сервисы и сдайте профессиональный отчёт.",
                         "sources": "SIEM, AUTH, AUTH-HOST, EDR, DNS, FIREWALL, MAIL, HEALTH, IAM, ITSM, VPN"}}
COMING = [{"id": "employee", "title": "The Compromised Employee"}, {"id": "silent", "title": "Silent Intrusion"},
          {"id": "database", "title": "The Database Incident"}, {"id": "enterprise", "title": "Enterprise Compromise"}]


@router.get("/missions")
def missions():
    h = _history()
    best = {}
    for x in h:
        k = f"{x['mission']}:{x['level']}"
        best[k] = max(best.get(k, 0), x["score"])
    c = _load()
    return {"missions": [{"id": k, **v, "levels": [{"id": l, "ru": LEVEL_RU[l], "best": best.get(f"{k}:{l}"),
                                                     "stages": len(LEVEL_CFG[l]["stages"]),
                                                     "limit": LEVEL_CFG[l]["limit"]} for l in LEVELS]}
                         for k, v in MISSIONS.items()],
            "coming": COMING, "active": bool(c and not c.get("result")),
            "history": h[-20:][::-1]}


@router.post("/start")
async def start(request: Request):
    b = await request.json()
    lvl = b.get("level", "beginner")
    if b.get("mission", "blackout") not in MISSIONS or lvl not in LEVELS:
        return _err("Неизвестная миссия или уровень")
    with _lock:
        g = _gen_blackout(lvl)
        now = time.time()
        c = {"mission": "blackout", "level": lvl, "started": now, "last_tick": now, "events": g["events"],
             "evidence": {}, "fp": [], "severity": None, "notes": "", "actions": [], "log": [],
             "actions_state": {"isolated": [], "triaged": [], "reimaged": [], "disabled": [], "reset": [], "revoked": [],
                               "blocked": [], "evidence_destroyed": []},
             "escalated": [], "impact_rub": 0.0, "downtime": {}, "erp_stopped": "IM" in LEVEL_CFG[lvl]["stages"], "result": None}
        _save(c)
        _export_files(c)
        return _public(c)


def _export_files(c):
    """Also drop the raw logs into ~/cases/blackout/ so they can be grepped in the terminal."""
    d = HOME / "cases" / "blackout"
    d.mkdir(parents=True, exist_ok=True)
    for f in d.glob("*.log"):
        f.unlink()
    by = {}
    for e in c["events"]:
        by.setdefault(e["source"].lower(), []).append(
            f"{e['ts']} id={e['id']} host={e['host']} user={e['user']} src={e['src']} dst={e['dst']} "
            f"{('level=' + e['level'] + ' ') if e['level'] else ''}{e['summary']} "
            + " ".join(f"{k}={v}" for k, v in e["details"].items()))
    for k, lines in by.items():
        (d / f"{k}.log").write_text("\n".join(lines) + "\n")


@router.get("/case")
def case():
    return _with_case(lambda c: _public(c))


@router.post("/evidence")
async def evidence(request: Request):
    b = await request.json()

    def fn(c):
        if c.get("result"):
            raise ValueError("Расследование завершено")
        eid = b.get("id")
        if eid not in {e["id"] for e in c["events"]}:
            raise ValueError("Нет такого события")
        if b.get("remove"):
            c["evidence"].pop(eid, None)
        else:
            if b.get("stage") not in STAGE_IDS:
                raise ValueError("Укажите стадию атаки")
            c["evidence"][eid] = {"stage": b["stage"], "tech": str(b.get("tech", ""))[:40], "note": str(b.get("note", ""))[:300]}
        return _public(c)
    return _with_case(fn)


@router.post("/fp")
async def fp(request: Request):
    b = await request.json()

    def fn(c):
        eid = b.get("id")
        if eid in c["fp"]:
            c["fp"].remove(eid)
        elif eid in {e["id"] for e in c["events"]}:
            c["fp"].append(eid)
        return _public(c)
    return _with_case(fn)


@router.post("/meta")
async def meta(request: Request):
    b = await request.json()

    def fn(c):
        if "severity" in b and b["severity"] in ("low", "medium", "high", "critical"):
            c["severity"] = b["severity"]
        if "notes" in b:
            c["notes"] = str(b["notes"])[:5000]
        return _public(c)
    return _with_case(fn)


@router.post("/action")
async def action(request: Request):
    b = await request.json()

    def fn(c):
        if c.get("result"):
            raise ValueError("Расследование завершено")
        msg = _act(c, b.get("type", ""), str(b.get("target", "")))
        el = _elapsed_min(c)
        c["actions"].append({"t": time.time(), "clock": f"+{int(el)}:{int((el % 1) * 60):02d}", "type": b.get("type"),
                             "target": b.get("target", ""), "result": msg})
        out = _public(c); out["message"] = msg
        return out
    return _with_case(fn)


@router.post("/submit")
async def submit(request: Request):
    b = await request.json()

    def fn(c):
        if c.get("result"):
            raise ValueError("Уже сдано")
        rep = {"summary": str(b.get("summary", ""))[:4000], "initial": b.get("initial", ""),
               "assets": [x for x in b.get("assets", []) if isinstance(x, str)][:40],
               "root_cause": b.get("root_cause", ""), "recs": [x for x in b.get("recs", []) if x in RECOMMENDATIONS],
               "impact": str(b.get("impact", ""))[:2000], "uncertainties": str(b.get("uncertainties", ""))[:2000],
               "time_corrections": str(b.get("time_corrections", ""))[:200]}
        c["report_in"] = rep
        _score(c, rep)
        return _public(c)
    return _with_case(fn)
