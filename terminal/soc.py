"""Live SOC Shift - the player runs a whole SOC shift.

A stream of SIEM alerts, employee tickets and incidents arrives over (compressed) game
time. Each item has hidden ground truth: is it a real incident, a false positive or a
routine request; its correct priority; the acceptable response. The ticket text alone is
often ambiguous - the deciding facts are in the log store the player searches (VPN, auth,
mail, proxy, EDR, ITSM). Decisions have consequences: a real incident left too long or
closed as a false positive produces a follow-up incident; isolating a critical server
hurts the business. At the end of the shift the player writes a handover note and gets an
item-by-item debrief.

Everything is synthetic (fictional company «Нордвейв», .example domains, RFC 5737 IPs).
"""
from __future__ import annotations

import json
import os
import random
import threading
import time
from datetime import date
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

HOME = Path(os.environ.get("TERM_WORKDIR", os.path.expanduser("~")))
DIR = HOME / ".soc"
STATE = DIR / "shift.json"
HISTORY = DIR / "history.json"
SCALE = float(os.environ.get("SOC_TIME_SCALE", "20"))      # game minutes per real minute
router = APIRouter(prefix="/soc", tags=["soc-shift"])
_lock = threading.Lock()

SLA = {"P1": 15, "P2": 30, "P3": 120, "P4": 480}            # game minutes to resolve
SHIFT_START = 9 * 60                                         # 09:00
LEVELS = {"junior": {"ru": "Младший аналитик", "items": 10, "len": 240, "variants": 0.35},
          "senior": {"ru": "Старший аналитик", "items": 16, "len": 300, "variants": 0.6}}
ACTIONS = {
    "close_fp": "Закрыть как ложное срабатывание",
    "close_info": "Закрыть: угрозы нет, атака заблокирована (наблюдать)",
    "block_ip": "Заблокировать внешний IP",
    "block_sender": "Удалить письмо у всех получателей и заблокировать отправителя",
    "isolate": "Изолировать источник (заражённый хост) и передать в IR",
    "disable_acc": "Отключить учётку, сбросить пароль, завершить сессии",
    "reset_pw": "Сбросить пароль и проверить входы пользователя",
    "fulfil": "Выполнить запрос по процедуре",
    "reject": "Отклонить запрос и предупредить сотрудника/руководителя",
    "to_ops": "Передать администраторам (эксплуатационная проблема)",
}
CRITICAL_HOSTS = {"DC-01", "FS-01", "ERP-01", "MAIL-01"}


# =========================================================================== scenario templates
# Each template returns (item, events). item: title, source, text, host, user, truth{cls, prio, actions, why}
def _ip(r):
    return f"203.0.113.{r.randint(10, 240)}"


def t_vpn_bruteforce(r, variant):
    ip, u = _ip(r), r.choice(["a.petrov", "o.belova", "m.ivanova"])
    ev = [("VPN", "VPN-GW", u, ip, f"Неудачная аутентификация {u} с {ip}") for _ in range(r.randint(25, 60))]
    if variant:
        ev.append(("VPN", "VPN-GW", u, ip, f"УСПЕШНАЯ аутентификация {u} с {ip}, выдан адрес 10.30.0.{r.randint(10, 99)}"))
        ev.append(("AUTH", "DC-01", u, "10.30.0.0/24", f"Kerberos TGT для {u} с VPN-адреса"))
        tr = {"cls": "tp", "prio": "P1", "actions": ["disable_acc"],
              "why": f"После серии ошибок был успешный вход {u} с {ip} — учётка скомпрометирована, нужно немедленно отключить её."}
    else:
        tr = {"cls": "tp", "prio": "P3", "actions": ["block_ip"],
              "why": f"Подбор пароля к VPN с {ip}, успешных входов нет — блокируем источник, срочности P1 нет."}
    return {"title": "SIEM: подбор пароля к VPN", "source": "SIEM", "host": "VPN-GW", "user": u, "ip": ip,
            "text": f"Правило AUTH-BRUTE: более 20 неудачных попыток входа в VPN для {u} с {ip} за 10 минут."}, ev, tr


def t_phish_report(r, variant):
    u = r.choice(["k.morozova", "o.belova", "d.lebedev"])
    snd = r.choice(["buh-nordwave@invoice-pay.example", "hr-portal@nordwave-hr.example"])
    others = r.sample(["a.petrov", "m.ivanova", "s.orlov", "e.kim", "v.popov"], 3)
    ev = [("MAIL", "MAIL-01", x, snd, f"Доставлено письмо «Сверка расчётов за декабрь» от {snd}, вложение act_12.html") for x in [u] + others]
    if variant:
        clk = others[0]
        ev.append(("PROXY", "PROXY-01", clk, "", f"{clk}: GET http://login-nordwave.example/owa/ → 200 (форма ввода пароля)"))
        ev.append(("PROXY", "PROXY-01", clk, "", f"{clk}: POST http://login-nordwave.example/owa/auth → 302"))
        tr = {"cls": "tp", "prio": "P2", "actions": ["reset_pw", "disable_acc", "block_sender"],
              "why": f"Письмо получили 4 человека, {clk} ввёл пароль на фишинговой странице (POST в прокси). Срочно сбросить пароль {clk}; письмо удалить у всех."}
    else:
        tr = {"cls": "tp", "prio": "P3", "actions": ["block_sender"],
              "why": "Фишинг, но переходов и ввода пароля по прокси нет — удалить письма у всех и заблокировать отправителя."}
    return {"title": "Тикет: подозрительное письмо", "source": "Сотрудник", "host": "MAIL-01", "user": u, "ip": "",
            "text": f"{u}: «Пришло письмо от какой-то бухгалтерии со ссылкой, просят войти и подтвердить сверку. Я не открывала. Это нормально?»"}, ev, tr


def t_eicar(r, variant):
    h = r.choice(["WS-HR-01", "WS-MKT-02"])
    ev = [("EDR", h, "d.sokolov", "", f"Обнаружен EICAR-Test-File в C:\\Temp\\eicar.com на {h}")]
    if not variant:
        ev.insert(0, ("ITSM", "ITSM", "d.sokolov", "", f"CHG-{r.randint(3000, 3999)}: проверка срабатывания антивируса тестовым файлом EICAR на {h}, исполнитель d.sokolov"))
        tr = {"cls": "fp", "prio": "P4", "actions": ["close_fp"], "why": "Плановая проверка антивируса по заявке — тестовый файл EICAR безопасен."}
    else:
        ev.append(("EDR", h, "o.belova", "", f"Также обнаружен Trojan.Generic в C:\\Users\\o.belova\\Downloads\\scan_doc.exe на {h}"))
        tr = {"cls": "tp", "prio": "P2", "actions": ["isolate"],
              "why": "Помимо тестового EICAR на хосте найден настоящий троян в Загрузках — изолировать."}
    return {"title": "SIEM: обнаружено вредоносное ПО", "source": "SIEM", "host": h, "user": "", "ip": "",
            "text": f"Антивирус на {h} сообщил об обнаружении вредоносного файла. Уровень: high."}, ev, tr


def t_travel(r, variant):
    u = r.choice(["a.petrov", "e.kim"])
    if not variant:
        ev = [("VPN", "VPN-GW", u, "ams-1.vpn.nordwave.local", f"{u} подключён через корпоративный VPN, точка выхода Амстердам"),
              ("HR", "HR", u, "", f"{u}: командировка 05–09.12, Амстердам (приказ К-{r.randint(100, 999)})")]
        tr = {"cls": "fp", "prio": "P4", "actions": ["close_fp"], "why": "Сотрудник в командировке и вошёл через корпоративный VPN — перемещение объяснимо."}
    else:
        ip = _ip(r)
        ev = [("AUTH", "M365", u, ip, f"Вход {u} в почту из Сингапура ({ip}), клиент: python-requests/2.31"),
              ("AUTH", "M365", u, "", f"Вход {u} из Москвы 20 мин назад"),
              ("MAIL", "MAIL-01", u, ip, f"Создано правило пересылки всех писем {u} на inbox-backup@mailbox-free.example")]
        tr = {"cls": "tp", "prio": "P1", "actions": ["disable_acc"],
              "why": "Вход скриптом из другой страны и создание правила пересылки почты — учётка захвачена."}
    return {"title": "SIEM: невозможное перемещение", "source": "SIEM", "host": "M365", "user": u, "ip": "",
            "text": f"Правило IDN-TRAVEL: входы {u} из двух удалённых городов за короткий интервал."}, ev, tr


def t_pw_reset(r, variant):
    u = r.choice(["s.orlov", "v.popov", "e.kim"])
    if not variant:
        ev = [("ITSM", "ITSM", u, "", f"REQ-{r.randint(5000, 5999)}: сброс пароля {u}, личность подтверждена звонком на номер из справочника")]
        tr = {"cls": "req", "prio": "P4", "actions": ["fulfil"], "why": "Обычная заявка, личность подтверждена по процедуре — выполнить."}
        text = f"{u}: «Забыл пароль после отпуска, сбросьте пожалуйста. Звонил на линию поддержки.»"
    else:
        ev = [("MAIL", "MAIL-01", "ceo", "ceo.nordwave@gmail-secure.example", "Письмо «Срочно сбросьте мне пароль, я в аэропорту» с внешнего адреса"),
              ("HR", "HR", "ceo", "", "Генеральный директор сегодня в офисе (совещание 10:00–13:00)")]
        tr = {"cls": "tp", "prio": "P2", "actions": ["reject"],
              "why": "Запрос с внешнего похожего домена от имени директора, который в офисе — социальная инженерия."}
        text = "Письмо от «генерального директора»: «Срочно сбросьте пароль и пришлите новый на эту почту, я в аэропорту, нет времени.»"
    return {"title": "Тикет: сброс пароля", "source": "Сотрудник", "host": "ITSM", "user": u, "ip": "", "text": text}, ev, tr


def t_share_access(r, variant):
    u = r.choice(["m.ivanova", "d.lebedev"])
    rq = f"REQ-{r.randint(6000, 6999)}"
    if variant:
        ev = [("ITSM", "ITSM", u, "", f"{rq}: доступ {u} к \\\\FS-01\\Finance — согласование руководителя: НЕТ")]
        tr = {"cls": "req", "prio": "P4", "actions": ["reject"], "why": "Нет согласования владельца ресурса — отклонить до согласования."}
    else:
        ev = [("ITSM", "ITSM", u, "", f"{rq}: доступ {u} к \\\\FS-01\\Finance — согласовано финансовым директором")]
        tr = {"cls": "req", "prio": "P4", "actions": ["fulfil"], "why": "Согласование есть — выполнить по процедуре."}
    return {"title": "Тикет: доступ к папке финансов", "source": "Сотрудник", "host": "FS-01", "user": u, "ip": "",
            "text": f"{u}: «Дайте доступ к папке Finance, нужно для квартального отчёта. Заявка {rq}.»"}, ev, tr


def t_mass_rename(r, variant):
    h = "FS-01"
    u = r.choice(["k.morozova", "s.orlov"])
    ev = [("EDR", h, u, "", f"Переименовано {r.randint(1800, 4000)} файлов в \\\\FS-01\\Finance за 3 минуты, расширение .locked"),
          ("EDR", h, u, "", "Создан файл README_RESTORE.txt в 140 каталогах"),
          ("AUTH", h, u, "10.20.3.33", f"Сетевой вход {u} с WS-FIN-03")]
    tr = {"cls": "tp", "prio": "P1", "actions": ["isolate"],
          "why": "Массовое шифрование файлов по сети — признак шифровальщика. Изолировать источник — WS-FIN-03 (виден в сетевом входе); "
                 "сам FS-01 не отключать целиком: остановится бухгалтерия, файлы восстанавливаются из копии."}
    return {"title": "SIEM: массовое изменение файлов", "source": "SIEM", "host": h, "user": u, "ip": "", "target": "WS-FIN-03",
            "text": "Правило FILE-MASS-RENAME на файловом сервере FS-01. Уровень: critical."}, ev, tr


def t_disk(r, variant):
    ev = [("HEALTH", "LOG-01", "", "", "Свободно 4% на /var/log (рост 2 ГБ/ч после обновления агента)")]
    tr = {"cls": "ops", "prio": "P3", "actions": ["to_ops"], "why": "Эксплуатационная проблема, не атака: передать администраторам."}
    return {"title": "Мониторинг: заканчивается место на сервере журналов", "source": "Мониторинг", "host": "LOG-01", "user": "", "ip": "",
            "text": "На LOG-01 осталось 4% свободного места. Если место кончится — SIEM перестанет получать журналы."}, ev, tr


def t_scan(r, variant):
    if not variant:
        ev = [("ITSM", "ITSM", "", "", f"CHG-{r.randint(2000, 2999)}: плановое сканирование уязвимостей 09:00–12:00 со SCAN-01 (10.20.9.5)"),
              ("FIREWALL", "FW-01", "", "10.20.9.5", "10.20.9.5 → 10.20.2.0/24, 1000 портов")]
        tr = {"cls": "fp", "prio": "P4", "actions": ["close_fp"], "why": "Плановое сканирование по заявке с утверждённого сканера."}
        src = "10.20.9.5"
    else:
        src = "10.20.3.52"
        ev = [("FIREWALL", "FW-01", "m.ivanova", src, f"{src} (WS-MKT-02) → 10.20.2.0/24, 1000 портов"),
              ("EDR", "WS-MKT-02", "m.ivanova", "", "Запуск nmap.exe из C:\\Users\\m.ivanova\\AppData\\Local\\Temp\\")]
        tr = {"cls": "tp", "prio": "P2", "actions": ["isolate"],
              "why": "Сканирование идёт с рабочей станции маркетолога, а не со сканера — хост, вероятно, скомпрометирован."}
    return {"title": "SIEM: сканирование портов", "source": "SIEM", "host": "FW-01", "user": "", "ip": src,
            "target": "WS-MKT-02" if variant else "SCAN-01",
            "text": f"Правило NET-PORTSCAN: {src} обращается к множеству портов серверного сегмента."}, ev, tr


def t_new_admin(r, variant):
    acc = r.choice(["svc_update", "adm_temp", "support2"])
    if variant:
        ev = [("ITSM", "ITSM", "d.sokolov", "", f"CHG-{r.randint(4000, 4999)}: создать сервисную учётку {acc} для системы обновлений, согласовано CISO")]
        tr = {"cls": "fp", "prio": "P4", "actions": ["close_fp"], "why": "Учётка создана по согласованной заявке."}
    else:
        ev = [("AUTH", "DC-01", "svc_backup", "10.20.3.33", f"Создана учётная запись {acc}, добавлена в Domain Admins, инициатор svc_backup с 10.20.3.33"),
              ("ITSM", "ITSM", "", "", f"Заявок на создание {acc} нет")]
        tr = {"cls": "tp", "prio": "P1", "actions": ["disable_acc"],
              "why": "Новый доменный администратор создан сервисной учёткой с рабочей станции без заявки — признак захвата домена."}
    return {"title": "SIEM: новый член Domain Admins", "source": "SIEM", "host": "DC-01", "user": acc, "ip": "",
            "text": f"Правило IAM-PRIV-GROUP: {acc} добавлен в группу Domain Admins."}, ev, tr


def t_beacon(r, variant):
    h, u, d = "WS-FIN-07", "e.kim", r.choice(["cdn-sync-telemetry.example", "update-check-srv.example"])
    ev = [("DNS", h, u, "", f"Запрос {d} (домен зарегистрирован 4 дня назад)") for _ in range(6)]
    ev.append(("PROXY", "PROXY-01", u, "", f"{u}@{h}: POST https://{d}/api/v2/ping каждые 300 с, 48 раз за 4 часа"))
    tr = {"cls": "tp", "prio": "P2", "actions": ["isolate"],
          "why": "Периодические обращения к молодому домену с ровным интервалом — маяк C2. Изолировать хост."}
    return {"title": "SIEM: обращения к новому домену", "source": "SIEM", "host": h, "user": u, "ip": "",
            "text": f"Правило DNS-NEWDOMAIN: {h} регулярно обращается к недавно зарегистрированному домену."}, ev, tr


def t_usb(r, variant):
    h, u = "WS-FIN-03", "k.morozova"
    if not variant:
        ev = [("EDR", h, u, "", "Подключён USB-накопитель Kingston IronKey S/N KX-4471 (шифрованный)"),
              ("ITSM", "ITSM", u, "", "Инвентарь: IronKey S/N KX-4471 выдан k.morozova (бухгалтерия)")]
        tr = {"cls": "fp", "prio": "P4", "actions": ["close_fp"], "why": "Корпоративный шифрованный накопитель, выдан этому сотруднику."}
    else:
        ev = [("EDR", h, u, "", "Подключён USB-накопитель SanDisk S/N 4C53-0001 (не в инвентаре)"),
              ("EDR", h, u, "", "Скопировано 3,2 ГБ из \\\\FS-01\\Finance\\Payroll на E:\\")]
        tr = {"cls": "tp", "prio": "P2", "actions": ["disable_acc", "isolate"],
              "why": "Неучтённая флешка и копирование ведомостей зарплаты — возможная утечка инсайдером."}
    return {"title": "DLP: подключён USB-накопитель", "source": "DLP", "host": h, "user": u, "ip": "",
            "text": f"На {h} ({u}) подключено съёмное устройство."}, ev, tr


def t_slow_pc(r, variant):
    h, u = "WS-SALES-04", "v.popov"
    if variant:
        ev = [("EDR", h, u, "", "Процесс sysupd.exe из C:\\Users\\v.popov\\AppData\\Roaming\\ — CPU 98% 6 часов"),
              ("FIREWALL", "FW-01", u, "", "WS-SALES-04 → pool.coin-mine.example:3333 (stratum)")]
        tr = {"cls": "tp", "prio": "P3", "actions": ["isolate"], "why": "Майнер криптовалюты (соединение к пулу) — изолировать и очистить."}
    else:
        ev = [("EDR", h, u, "", "Процесс TiWorker.exe (Windows Update) — CPU 70% 25 минут"),
              ("ITSM", "ITSM", "", "", "Сегодня ночью раскатка обновлений Windows на отдел продаж")]
        tr = {"cls": "ops", "prio": "P4", "actions": ["to_ops", "close_fp"], "why": "Тормозит из-за установки обновлений Windows — не инцидент."}
    return {"title": "Тикет: компьютер сильно тормозит", "source": "Сотрудник", "host": h, "user": u, "ip": "",
            "text": f"{u}: «Ноутбук гудит и тормозит с утра, ничего не запускал.»"}, ev, tr


def t_waf(r, variant):
    ip = _ip(r)
    ev = [("WAF", "WAF-01", "", ip, f"{ip}: GET /catalog?id=1' OR '1'='1 → 403 (заблокировано)") for _ in range(r.randint(30, 80))]
    tr = {"cls": "tp", "prio": "P4", "actions": ["close_info", "block_ip"],
          "why": "Попытки SQL-инъекции, все заблокированы WAF (403) — угрозы сейчас нет, можно заблокировать источник."}
    return {"title": "WAF: попытки SQL-инъекции", "source": "WAF", "host": "WAF-01", "user": "", "ip": ip,
            "text": f"WAF заблокировал серию подозрительных запросов к сайту с {ip}."}, ev, tr


def t_bec(r, variant):
    ev = [("MAIL", "MAIL-01", "acc.buh", "director@nordwave-group.example", "Письмо «Смена реквизитов поставщика ООО Логистик-Сервис, оплатить сегодня»"),
          ("MAIL", "MAIL-01", "", "", "Домен nordwave-group.example зарегистрирован 2 дня назад; настоящий домен компании nordwave.local")]
    tr = {"cls": "tp", "prio": "P2", "actions": ["reject", "block_sender"],
          "why": "Подмена реквизитов с похожего домена (BEC) — остановить платёж, предупредить бухгалтерию, заблокировать отправителя."}
    return {"title": "Тикет: смена реквизитов поставщика", "source": "Сотрудник", "host": "MAIL-01", "user": "acc.buh", "ip": "",
            "text": "Бухгалтерия: «Директор прислал новые реквизиты поставщика, просит оплатить сегодня. Проверьте, пожалуйста, всё ли ок с письмом.»"}, ev, tr


TEMPLATES = [t_vpn_bruteforce, t_phish_report, t_eicar, t_travel, t_pw_reset, t_share_access, t_mass_rename, t_disk,
             t_scan, t_new_admin, t_beacon, t_usb, t_slow_pc, t_waf, t_bec]

FOLLOWUP = {
    "disable_acc": "Через учётку злоумышленник получил доступ к почте и файлам — инцидент развился.",
    "isolate": "Заражение распространилось на соседние хосты — инцидент развился.",
    "block_sender": "Ещё несколько сотрудников перешли по ссылке — инцидент развился.",
    "reject": "Сотрудник выполнил указание мошенников — инцидент развился.",
    "reset_pw": "Похищенный пароль использован для входа — инцидент развился.",
}


def _gen(level: str, seed: str) -> dict:
    cfg = LEVELS[level]
    r = random.Random(seed)
    pool = TEMPLATES[:]
    r.shuffle(pool)
    pool = (pool * 2)[:cfg["items"]]
    span = cfg["len"] - 60
    arrivals = sorted(r.randint(0, span) for _ in pool)
    arrivals[0] = 0
    items, events = [], []
    for n, (tpl, at) in enumerate(zip(pool, arrivals)):
        variant = r.random() < cfg["variants"]
        it, ev, tr = tpl(r, variant)
        iid = f"SOC-{1000 + n * 7 + r.randint(0, 6)}"
        it.update({"id": iid, "arrive": at, "truth": tr})
        items.append(it)
        for k, (src, host, user, addr, text) in enumerate(ev):
            events.append({"id": f"L{len(events) + 1:05d}", "t": max(0, at - r.randint(1, 40)) if k < len(ev) - 1 else max(0, at - 1),
                           "source": src, "host": host, "user": user, "addr": addr, "text": text})
    # background noise
    hosts = ["WS-FIN-03", "WS-HR-01", "WS-MKT-02", "WS-SALES-04", "WS-FIN-07"]
    users = ["k.morozova", "o.belova", "m.ivanova", "v.popov", "e.kim", "a.petrov"]
    for i in range(cfg["items"] * 25):
        u, h = r.choice(users), r.choice(hosts)
        kind = r.random()
        t = r.randint(0, cfg["len"])
        if kind < 0.3:
            events.append({"id": "", "t": t, "source": "AUTH", "host": "DC-01", "user": u, "addr": "", "text": f"Kerberos TGT для {u} с {h}"})
        elif kind < 0.55:
            events.append({"id": "", "t": t, "source": "PROXY", "host": "PROXY-01", "user": u, "addr": "", "text": f"{u}: GET https://{r.choice(['intranet.nordwave.local', 'news-portal.example', 'erp.nordwave.local'])}/ → 200"})
        elif kind < 0.75:
            events.append({"id": "", "t": t, "source": "MAIL", "host": "MAIL-01", "user": u, "addr": "", "text": "Доставлено письмо от partner@logistics-partner.example"})
        elif kind < 0.9:
            events.append({"id": "", "t": t, "source": "EDR", "host": h, "user": u, "addr": "", "text": f"Запуск {r.choice(['outlook.exe', 'excel.exe', 'chrome.exe', 'teams.exe'])}"})
        else:
            events.append({"id": "", "t": t, "source": "VPN", "host": "VPN-GW", "user": u, "addr": "", "text": f"{u} подключён к VPN (Москва)"})
    events.sort(key=lambda e: e["t"])
    for i, e in enumerate(events):
        e["id"] = f"L{i + 1:05d}"
    return {"items": items, "events": events}


# =========================================================================== state
def _load():
    try:
        return json.loads(STATE.read_text())
    except Exception:
        return None


def _save(s):
    DIR.mkdir(parents=True, exist_ok=True)
    t = STATE.with_suffix(".tmp"); t.write_text(json.dumps(s, ensure_ascii=False)); t.replace(STATE)


def _hist():
    try:
        return json.loads(HISTORY.read_text())
    except Exception:
        return []


def _now(s) -> float:
    if s.get("result"):
        return s["result"]["game_min"]
    return min(LEVELS[s["level"]]["len"], (time.time() - s["started"]) * SCALE / 60)


def _clock(m: float) -> str:
    m = int(SHIFT_START + m)
    return f"{m // 60:02d}:{m % 60:02d}"


def _tick(s):
    if s.get("result"):
        return
    now = _now(s)
    for it in list(s["items"]):
        tr, d = it["truth"], s["decisions"].get(it["id"])
        if tr["cls"] != "tp" or it.get("followup_done") or it["arrive"] > now:
            continue
        unresolved_late = not d and now > it["arrive"] + 2 * SLA[tr["prio"]]
        dismissed = d and d["cls"] in ("fp", "ops", "req") and d["action"] not in tr["actions"] and now > d["t"] + 30
        wrong_action = d and d["cls"] == "tp" and d["action"] not in tr["actions"] and now > d["t"] + 30
        if unresolved_late or dismissed or wrong_action:
            it["followup_done"] = True
            act = tr["actions"][0]
            fid = it["id"] + "-F"
            s["items"].append({"id": fid, "arrive": round(now, 1), "title": "ЭСКАЛАЦИЯ: " + it["title"].split(": ", 1)[-1],
                               "source": "Инцидент", "host": it["host"], "user": it["user"], "ip": it.get("ip", ""), "target": it.get("target", it["host"]),
                               "text": FOLLOWUP.get(act, "Инцидент развился.") + f" Связано с {it['id']}.",
                               "followup_of": it["id"],
                               "truth": {"cls": "tp", "prio": "P1", "actions": tr["actions"], "why": "Последствие: " + tr["why"]}})
            s["log"].append({"t": round(now, 1), "text": f"{it['id']}: инцидент развился — создан {fid} (P1)."})
    if now >= LEVELS[s["level"]]["len"] and not s.get("time_up"):
        s["time_up"] = True
        s["log"].append({"t": round(now, 1), "text": "Смена окончена. Напишите передачу смены и завершите."})


def _pub_item(it, s, now):
    d = s["decisions"].get(it["id"])
    out = {k: it[k] for k in ("id", "title", "source", "host", "user", "text")}
    out.update({"ip": it.get("ip", ""), "arrive": it["arrive"], "arrive_clock": _clock(it["arrive"]),
                "decision": d, "followup_of": it.get("followup_of"), "prio_set": (s["prio"].get(it["id"]))})
    p = s["prio"].get(it["id"])
    if p:
        out["due_clock"] = _clock(it["arrive"] + SLA[p]); out["due_in"] = round(it["arrive"] + SLA[p] - now, 1)
    return out


def _public(s):
    now = _now(s)
    vis = [it for it in s["items"] if it["arrive"] <= now]
    return {"level": s["level"], "level_ru": LEVELS[s["level"]]["ru"], "mode": s["mode"], "game_min": round(now, 1),
            "clock": _clock(now), "end_clock": _clock(LEVELS[s["level"]]["len"]), "scale": SCALE,
            "items": [_pub_item(it, s, now) for it in vis], "pending": len(s["items"]) - len(vis),
            "events": [e for e in s["events"] if e["t"] <= now], "log": s["log"][-20:], "actions": ACTIONS,
            "sla": SLA, "result": s.get("result"), "handover": s.get("handover", ""), "time_up": bool(s.get("time_up"))}


# =========================================================================== scoring
def _finish(s, auto=False, handover=""):
    now = _now(s)
    if handover:
        s["handover"] = handover
    rows, tot, mx = [], 0.0, 0.0
    # every item of the shift counts: finishing early does not make the remaining queue disappear
    vis = list(s["items"])
    for it in vis:
        tr, d, p = it["truth"], s["decisions"].get(it["id"]), s["prio"].get(it["id"])
        pts = {"Приоритет": 0.0, "Классификация": 0.0, "Действие": 0.0, "SLA": 0.0, "Обоснование": 0.0}
        order = ["P1", "P2", "P3", "P4"]
        if p:
            diff = abs(order.index(p) - order.index(tr["prio"]))
            pts["Приоритет"] = 1.0 if diff == 0 else (0.5 if diff == 1 else 0)
        if d:
            pts["Классификация"] = 1.0 if d["cls"] == tr["cls"] else 0
            pts["Действие"] = 1.5 if d["action"] in tr["actions"] else 0
            pts["SLA"] = 1.0 if d["t"] <= it["arrive"] + SLA[tr["prio"]] else 0.3
            pts["Обоснование"] = 0.5 if len(d.get("note", "")) >= 25 else 0
        m = 5.0
        got = sum(pts.values())
        tot += got; mx += m
        rows.append({"id": it["id"], "title": it["title"], "points": round(got, 1), "max": m, "parts": pts,
                     "decision": d, "prio": p, "truth": tr, "arrive_clock": _clock(it["arrive"]),
                     "closed_clock": _clock(d["t"]) if d else None, "followup": bool(it.get("followup_done"))})
    work = 80 * tot / mx if mx else 0
    open_items = [it["id"] for it in vis if it["id"] not in s["decisions"] and it["arrive"] <= now]
    unseen = [it["id"] for it in vis if it["arrive"] > now]
    ho = s.get("handover", "")
    ho_pts = 0
    if len(ho.strip()) >= 40:
        ho_pts = (4 if len(ho) >= 120 else 2) \
            + (3 if all(i in ho for i in open_items) else (1 if any(i in ho for i in open_items) else 0)) \
            + (3 if any(w in ho.lower() for w in ("риск", "контрол", "проверить", "наблюд", "довести", "ждём", "ожида")) else 0)
    follow = sum(1 for it in s["items"] if it.get("followup_done"))
    crit = [a for a in s["isolated"] if a in CRITICAL_HOSTS]
    penalty = 4 * follow + 3 * len(crit)
    # discipline is earned by working the queue: an empty shift gets nothing for "no mistakes"
    handled = sum(1 for it in vis if it["id"] in s["decisions"]) / len(vis) if vis else 0
    disc = round(max(0, 10 - penalty) * handled, 1)
    ho_final = round(min(10, ho_pts) * handled, 1)
    total = max(0, round(work + ho_final + disc))
    total = min(100, total)
    fb = []
    if follow:
        fb.append(f"{follow} инцидент(а) развились из-за пропуска, неверного закрытия или неверного действия (−{4 * follow}).")
    if crit:
        fb.append(f"Изолированы критичные серверы {', '.join(crit)} — бизнес остановлен (−{3 * len(crit)}).")
    if open_items:
        fb.append(f"Не закрыто к концу смены: {', '.join(open_items)} — должно быть в передаче смены.")
    wrong_fp = [r["id"] for r in rows if r["decision"] and r["truth"]["cls"] == "tp" and r["decision"]["cls"] != "tp"]
    if wrong_fp:
        fb.append("Настоящие инциденты закрыты как не-инциденты: " + ", ".join(wrong_fp) + ".")
    over = [r["id"] for r in rows if r["decision"] and r["truth"]["cls"] != "tp" and r["decision"]["cls"] == "tp"]
    if over:
        fb.append("Ложные/рутинные обращения приняты за инциденты (лишняя нагрузка на IR): " + ", ".join(over) + ".")
    if unseen:
        fb.append(f"Смена сдана досрочно: {len(unseen)} обращений так и не были обработаны.")
    late = [r["id"] for r in rows if r["decision"] and r["parts"]["SLA"] < 1]
    if late:
        fb.append("Нарушен SLA: " + ", ".join(late) + ".")
    s["result"] = {"score": total, "work": round(work, 1), "handover_pts": ho_final, "discipline": disc,
                   "penalty": penalty, "rows": rows, "feedback": fb, "game_min": now, "auto": auto,
                   "open": open_items, "followups": follow}
    h = _hist(); h.append({"t": time.time(), "level": s["level"], "mode": s["mode"], "score": total, "items": len(rows)})
    DIR.mkdir(parents=True, exist_ok=True)
    HISTORY.write_text(json.dumps(h[-100:], ensure_ascii=False))


# =========================================================================== API
def _err(m, code=400):
    return JSONResponse({"error": m}, status_code=code)


def _with(fn):
    with _lock:
        s = _load()
        if not s:
            return _err("Смена не начата", 409)
        _tick(s)
        try:
            out = fn(s)
        except ValueError as e:
            _save(s)
            return _err(str(e))
        _save(s)
        return out


@router.get("/info")
def info():
    s = _load()
    return {"levels": {k: {"ru": v["ru"], "items": v["items"], "hours": v["len"] / 60} for k, v in LEVELS.items()},
            "active": bool(s and not s.get("result")), "history": _hist()[-15:][::-1], "today": date.today().isoformat(),
            "scale": SCALE}


@router.post("/start")
async def start(request: Request):
    b = await request.json()
    lvl, mode = b.get("level", "junior"), b.get("mode", "random")
    if lvl not in LEVELS or mode not in ("random", "daily"):
        return _err("Неизвестный уровень или режим")
    seed = f"daily:{date.today().isoformat()}:{lvl}" if mode == "daily" else f"rnd:{time.time_ns()}"
    g = _gen(lvl, seed)
    with _lock:
        s = {"level": lvl, "mode": mode, "seed": seed, "started": time.time(), "items": g["items"], "events": g["events"],
             "decisions": {}, "prio": {}, "isolated": [], "log": [], "result": None, "handover": ""}
        _save(s)
        return _public(s)


@router.get("/state")
def state():
    return _with(_public)


@router.post("/prio")
async def prio(request: Request):
    b = await request.json()

    def fn(s):
        if s.get("result") or s.get("time_up"):
            raise ValueError("Смена завершена — осталась только передача смены")
        if b.get("prio") not in SLA:
            raise ValueError("Приоритет P1–P4")
        if b.get("id") not in {it["id"] for it in s["items"] if it["arrive"] <= _now(s)}:
            raise ValueError("Нет такого обращения")
        s["prio"][b["id"]] = b["prio"]
        return _public(s)
    return _with(fn)


@router.post("/resolve")
async def resolve(request: Request):
    b = await request.json()

    def fn(s):
        if s.get("result") or s.get("time_up"):
            raise ValueError("Смена завершена — осталась только передача смены")
        iid = b.get("id")
        it = next((x for x in s["items"] if x["id"] == iid and x["arrive"] <= _now(s)), None)
        if not it:
            raise ValueError("Нет такого обращения")
        if iid in s["decisions"]:
            raise ValueError("Обращение уже закрыто")
        if iid not in s["prio"]:
            raise ValueError("Сначала назначьте приоритет")
        if b.get("cls") not in ("tp", "fp", "req", "ops"):
            raise ValueError("Выберите классификацию")
        if b.get("action") not in ACTIONS:
            raise ValueError("Выберите действие")
        if b["cls"] == "tp" and len(str(b.get("note", "")).strip()) < 10:
            raise ValueError("Для инцидента нужна заметка: что подтверждает и что сделано")
        s["decisions"][iid] = {"cls": b["cls"], "action": b["action"], "note": str(b.get("note", ""))[:1000],
                               "t": round(_now(s), 1), "prio": s["prio"][iid]}
        tgt = it.get("target", it["host"])
        if b["action"] == "isolate" and tgt in CRITICAL_HOSTS:
            s["isolated"].append(tgt)
            s["log"].append({"t": round(_now(s), 1), "text": f"Изолирован критичный сервер {tgt} — сервисы компании недоступны."})
        return _public(s)
    return _with(fn)


@router.post("/finish")
async def finish(request: Request):
    b = await request.json()

    def fn(s):
        if s.get("result"):
            raise ValueError("Смена уже завершена")
        _finish(s, handover=str(b.get("handover", ""))[:4000])
        return _public(s)
    return _with(fn)
