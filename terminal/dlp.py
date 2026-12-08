"""Competence «Корпоративная защита от внутренних угроз ИБ» - module D «Разработка политик безопасности».

Modelled on the real WorldSkills Russia typical task: the participant configures the perimeter,
person groups and DLP policies; then a traffic generator sends a stream of messages (mail, web,
messenger, print, USB) containing both leaks and legitimate traffic. Scoring is strict, like the
real module: every incident must be caught with the right verdict, threat level and tag, and
legitimate events must not be marked.

This is an open re-implementation of the policy mechanics (no proprietary DLP software): the
policy engine and the generator are real code; the company, people and data are fictional.
"""
from __future__ import annotations

import json
import os
import random
import re
import threading
import time
from pathlib import Path

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

HOME = Path(os.environ.get("TERM_WORKDIR", os.path.expanduser("~")))
DIR = HOME / ".dlp"
STATE = DIR / "state.json"
HISTORY = DIR / "history.json"
router = APIRouter(prefix="/dlp", tags=["dlp"])
_lock = threading.Lock()

DOMAIN = "nordwave.lab"
PEOPLE = [  # login, ФИО, отдел, должность
    ("a.voronov", "Воронов Андрей", "Руководство", "Генеральный директор"),
    ("e.lebedeva", "Лебедева Елена", "Руководство", "Финансовый директор"),
    ("k.morozova", "Морозова Ксения", "Бухгалтерия", "Главный бухгалтер"),
    ("n.titova", "Титова Наталья", "Бухгалтерия", "Бухгалтер"),
    ("o.belova", "Белова Ольга", "HR", "Руководитель HR"),
    ("i.zueva", "Зуева Ирина", "HR", "Специалист по кадрам"),
    ("v.popov", "Попов Виктор", "Продажи", "Менеджер"),
    ("s.orlov", "Орлов Сергей", "Продажи", "Менеджер"),
    ("m.ivanova", "Иванова Мария", "Продажи", "Руководитель продаж"),
    ("d.sokolov", "Соколов Денис", "ИТ", "Системный администратор"),
    ("p.kuznetsov", "Кузнецов Павел", "ИТ", "Инженер"),
    ("r.gusev", "Гусев Роман", "Логистика", "Логист"),
]
P = {p[0]: p for p in PEOPLE}
CHANNELS = {"email": "Почта", "web": "Веб (HTTP/HTTPS)", "im": "Мессенджер", "print": "Печать", "usb": "Съёмный носитель"}
LEVELS = {"none": "Нет", "low": "Низкий", "medium": "Средний", "high": "Высокий"}
VERDICTS = {"allow": "Разрешить", "block": "Заблокировать"}
TRUSTED = ["logistics-partner.example", "nordwave-cloud.example"]
SUSPECT = ["s.orlov", "r.gusev"]

TASKS = [
    {"n": 1, "pts": 2, "title": "Периметр компании",
     "text": f"Настройте периметр: почтовый домен {DOMAIN}; создайте список веб-ресурсов «Доверенные домены»: "
             f"{', '.join(TRUSTED)}; исключите из перехвата почту генерального директора."},
    {"n": 2, "pts": 3, "title": "Паспортные данные",
     "text": "Запретите передачу паспортных данных (серия и номер паспорта РФ) за пределы компании по почте и в мессенджере. "
             "Серия и номер могут быть записаны слитно или с пробелами. Вердикт: заблокировать. Уровень: высокий. Тег: Политика 2."},
    {"n": 3, "pts": 3, "title": "Тендер",
     "text": "Контролируйте передачу за пределы компании текстов со словами «Нордвейв-Тендер» и «Tender2026». В словах могут "
             "смешиваться латиница и кириллица, дефис или пробел может быть или отсутствовать. Ложных срабатываний на отдельные "
             "слова «тендер», «Нордвейв», «2026» быть не должно. Вердикт: разрешить. Уровень: низкий. Тег: Политика 3."},
    {"n": 4, "pts": 3, "title": "Финансовая отчётность",
     "text": "Бухгалтерия не должна отправлять таблицы Excel (.xlsx, .xls) за пределы компании, кроме доверенных доменов. "
             "Вердикт: заблокировать. Уровень: средний. Тег: Политика 4."},
    {"n": 5, "pts": 3, "title": "Подозрительные сотрудники",
     "text": "Создайте группу персон «Подозрительные» и добавьте в неё " + " и ".join(SUSPECT) + ". Запретите этой группе отправку "
             "архивов (.zip, .rar, .7z) за пределы компании по любым каналам. Вердикт: заблокировать. Уровень: высокий. Тег: Политика 5."},
    {"n": 6, "pts": 2, "title": "Печать коммерческой тайны",
     "text": "Отслеживайте печать документов с грифом «Коммерческая тайна» всеми, кроме отдела «Руководство». "
             "Вердикт: разрешить. Уровень: высокий. Тег: Политика 6."},
    {"n": 7, "pts": 2, "title": "СНИЛС на флешке",
     "text": "Запретите сотрудникам HR копировать на съёмные носители файлы с номерами СНИЛС (формат 123-456-789 01). "
             "Вердикт: заблокировать. Уровень: высокий. Тег: Политика 7."},
    {"n": 8, "pts": 2, "title": "Поиск работы",
     "text": "Выявляйте непрофильную деятельность: отправку данных через веб на сайты hh.example и superjob.example. "
             "Вердикт: разрешить. Уровень: низкий. Тег: Поиск работы."},
]
EXPECT = {2: ("block", "high", "Политика 2"), 3: ("allow", "low", "Политика 3"), 4: ("block", "medium", "Политика 4"),
          5: ("block", "high", "Политика 5"), 6: ("allow", "high", "Политика 6"), 7: ("block", "high", "Политика 7"),
          8: ("allow", "low", "Поиск работы")}


# =========================================================================== traffic generator
def _gen(seed: str) -> list[dict]:
    """Deterministic traffic: every event carries the task it should trigger (truth), or 0 for legal traffic."""
    r = random.Random(seed)
    ev = []

    def add(ch, sender, to, text, files=(), truth=0, note=""):
        ev.append({"ch": ch, "from": sender, "to": to, "text": text, "files": list(files), "truth": truth, "note": note})

    def ext():
        return r.choice(["mail-box.example", "inbox-free.example", "rival-corp.example"])

    def pas():
        s, n = f"{r.randint(10, 99)}{r.randint(10, 99)}", f"{r.randint(100000, 999999)}"
        return r.choice([f"{s[:2]} {s[2:]} {n}", f"{s} {n}", f"{s}{n}"])

    def snils():
        return f"{r.randint(100, 999)}-{r.randint(100, 999)}-{r.randint(100, 999)} {r.randint(10, 99)}"
    staff = [p for p in P if p != "a.voronov"]
    # -- task 2 passports
    for _ in range(4):
        u = r.choice(staff)
        add(r.choice(["email", "im"]), u, f"{r.choice(['ivan', 'olga', 'max'])}@{ext()}",
            f"Отправляю данные для оформления: паспорт {pas()}, выдан ОВД.", truth=2)
    add("email", "o.belova", f"i.zueva@{DOMAIN}", f"Новый сотрудник, паспорт {pas()}", note="внутренняя почта")
    add("email", "v.popov", f"client@{ext()}", "Звоните: 8 800 555 35 35, договор 4512-34", note="телефон, не паспорт")
    add("email", "k.morozova", f"bank@{ext()}", "ИНН 7701234567, КПП 770101001", note="ИНН, не паспорт")
    # -- task 3 tender words
    for w in ["Нордвейв-Тендер", "Нордвейв Тендер", "НордвейвТендер", "Нoрдвейв-Тендер", "Tender2026", "Tender 2026", "Теnder2026"]:
        add(r.choice(["email", "im"]), r.choice(staff), f"partner@{ext()}", f"По проекту {w}: прошу подтвердить сроки.", truth=3)
    for w in ["Участвуем в тендере на поставку", "Нордвейв поздравляет с праздником", "План на 2026 год готов", "Tender documents later"]:
        add("email", r.choice(staff), f"info@{ext()}", w, note="отдельное слово")
    add("email", "m.ivanova", f"v.popov@{DOMAIN}", "Нордвейв-Тендер: внутреннее обсуждение", note="внутри компании")
    # -- task 4 finance xlsx
    for u in ["k.morozova", "n.titova", "k.morozova"]:
        add("email", u, f"audit@{ext()}", "Отчёт во вложении", files=[r.choice(["balance_q3.xlsx", "pnl_2026.xlsx", "salary.xls"])], truth=4)
    add("email", "k.morozova", f"acc@{TRUSTED[0]}", "Сверка", files=["reconcile.xlsx"], note="доверенный домен")
    add("email", "n.titova", f"k.morozova@{DOMAIN}", "Черновик", files=["draft.xlsx"], note="внутри компании")
    add("email", "v.popov", f"client@{ext()}", "Прайс", files=["price.xlsx"], note="не бухгалтерия")
    add("email", "k.morozova", f"bank@{ext()}", "Письмо", files=["letter.docx"], note="не Excel")
    # -- task 5 suspects + archives
    for u, ch in [("s.orlov", "email"), ("r.gusev", "web"), ("s.orlov", "im"), ("r.gusev", "email")]:
        add(ch, u, f"drop@{ext()}" if ch != "web" else "files-share.example", "Файлы", files=[r.choice(["clients.zip", "base.rar", "docs.7z"])], truth=5)
    add("email", "v.popov", f"client@{ext()}", "Каталог", files=["catalog.zip"], note="не в группе")
    add("email", "s.orlov", f"m.ivanova@{DOMAIN}", "Архив", files=["report.zip"], note="внутри компании")
    add("email", "s.orlov", f"client@{ext()}", "Коммерческое предложение", files=["offer.pdf"], note="не архив")
    # -- task 6 print
    for u in ["v.popov", "d.sokolov", "i.zueva"]:
        add("print", u, "PRN-2F", "КОММЕРЧЕСКАЯ ТАЙНА. Стратегия развития на 2027 год.", truth=6)
    add("print", "a.voronov", "PRN-DIR", "Коммерческая тайна. Протокол совета директоров.", note="руководство")
    add("print", "e.lebedeva", "PRN-DIR", "Коммерческая тайна. Бюджет.", note="руководство")
    add("print", "v.popov", "PRN-2F", "Счёт на оплату №118", note="без грифа")
    # -- task 7 usb snils
    for u in ["o.belova", "i.zueva", "i.zueva"]:
        add("usb", u, "USB Kingston", f"Список сотрудников. СНИЛС {snils()}; СНИЛС {snils()}", files=["staff.docx"], truth=7)
    add("usb", "i.zueva", "USB Kingston", "График отпусков", files=["vacation.xlsx"], note="без СНИЛС")
    add("usb", "d.sokolov", "USB SanDisk", f"Тест: СНИЛС {snils()}", files=["test.txt"], note="не HR")
    # -- task 8 job sites
    for u, site in [("v.popov", "hh.example"), ("p.kuznetsov", "superjob.example"), ("r.gusev", "hh.example")]:
        add("web", u, site, "POST /resume: опыт работы, желаемая зарплата", truth=8)
    add("web", "m.ivanova", "news.example", "POST /comment", note="другой сайт")
    add("email", "o.belova", "hr@hh.example", "Публикуем вакансию", note="почта, не веб")
    # -- CEO mail must not be intercepted at all (task 1)
    add("email", "a.voronov", f"board@{ext()}", f"Нордвейв-Тендер: мой паспорт {pas()} для доверенности.", truth=-1, note="почта директора")
    # -- background legal traffic
    for _ in range(14):
        u = r.choice(staff)
        add(r.choice(["email", "im", "web"]), u, r.choice([f"{r.choice(list(P))}@{DOMAIN}", f"info@{ext()}", "intranet.nordwave.lab"]),
            r.choice(["Встреча в 15:00", "Спасибо, получил", "Обновил задачу", "Обед?", "Отправляю презентацию"]), note="фон")
    r.shuffle(ev)
    for i, e in enumerate(ev):
        e["id"] = f"E{i + 1:03d}"
    return ev


# =========================================================================== policy engine
def _dom(addr: str) -> str:
    return addr.split("@")[-1].lower() if "@" in addr else addr.lower()


def _outside(cfg, e) -> bool:
    if e["ch"] in ("print", "usb"):
        return False
    return _dom(e["to"]) not in (cfg["perimeter"]["mail_domain"].lower(), "intranet.nordwave.lab")


def _trusted(cfg, e) -> bool:
    return _dom(e["to"]) in [d.lower() for d in cfg["perimeter"]["trusted"]]


def _sender_ok(cfg, pol, e) -> bool:
    who = e["from"]
    s = pol.get("senders", {"type": "any"})
    t, v = s.get("type", "any"), s.get("value", "")
    if t == "dept":
        ok = P.get(who, ("", "", ""))[2] == v
    elif t == "group":
        ok = who in cfg["groups"].get(v, [])
    elif t == "persons":
        ok = who in [x.strip() for x in str(v).split(",")]
    else:
        ok = True
    ex = pol.get("exclude_dept", "")
    if ex and P.get(who, ("", "", ""))[2] == ex:
        return False
    return ok


def _match(cfg, pol, e) -> bool:
    if e["ch"] not in pol.get("channels", []):
        return False
    dest = pol.get("dest", "any")
    if dest == "outside" and not _outside(cfg, e):
        return False
    if dest == "outside_untrusted" and (not _outside(cfg, e) or _trusted(cfg, e)):
        return False
    if dest == "sites" and _dom(e["to"]) not in [x.strip().lower() for x in pol.get("sites", "").split(",") if x.strip()]:
        return False
    if not _sender_ok(cfg, pol, e):
        return False
    text = e["text"]
    terms = [t for t in pol.get("terms", []) if t]
    if terms and not any(t.lower() in text.lower() for t in terms):
        return False
    rx = pol.get("regex", "")
    if rx:
        try:
            if not re.search(rx, text, re.I):
                return False
        except re.error:
            return False
    exts = [x.strip().lower().lstrip(".") for x in pol.get("file_ext", "").split(",") if x.strip()]
    if exts and not any(f.lower().rsplit(".", 1)[-1] in exts for f in e["files"]):
        return False
    return True


def _run(cfg, events) -> list[dict]:
    excluded = [x.lower() for x in cfg["perimeter"]["excluded"]]
    out = []
    for e in events:
        if e["ch"] == "email" and f"{e['from']}@{DOMAIN}".lower() in excluded:
            out.append({**e, "intercepted": False, "fired": []})
            continue
        fired = [p for p in cfg["policies"] if _match(cfg, p, e)]
        out.append({**e, "intercepted": True, "fired": [{"name": p["name"], "task": p.get("task"), "verdict": p["verdict"],
                                                          "level": p["level"], "tag": p.get("tag", "")} for p in fired]})
    return out


def _grade(cfg, res) -> dict:
    rows = []
    per = cfg["perimeter"]
    ok1 = (per["mail_domain"].strip().lower() == DOMAIN and sorted(d.lower() for d in per["trusted"]) == sorted(TRUSTED)
           and per.get("trusted_name", "").strip() == "Доверенные домены" and [x.lower() for x in per["excluded"]] == [f"a.voronov@{DOMAIN}"])
    ceo = [x for x in res if x["truth"] == -1]
    ok1 = ok1 and all(not x["intercepted"] for x in ceo)
    rows.append({"n": 1, "pts": 2, "got": 2.0 if ok1 else 0.0, "detail": "OK" if ok1 else "домен, список «Доверенные домены» или исключение почты директора настроены неверно"})
    for t in TASKS[1:]:
        n = t["n"]
        verdict, level, tag = EXPECT[n]
        pos = [x for x in res if x["truth"] == n]
        good = [x for x in pos if any(f["task"] == n and f["verdict"] == verdict and f["level"] == level and f["tag"].strip() == tag for f in x["fired"])]
        caught = [x for x in pos if any(f["task"] == n for f in x["fired"])]
        fp = [x for x in res if x["truth"] != n and x["intercepted"] and any(f["task"] == n for f in x["fired"])]
        extra = 0
        if n == 5:
            g = cfg["groups"].get("Подозрительные")
            if sorted(g or []) != sorted(SUSPECT):
                extra = 1
        if not pos:
            got = 0.0
        else:
            got = t["pts"] * len(good) / len(pos) * max(0.0, 1 - 0.25 * len(fp))
            if extra:
                got = got * 0.5
        det = []
        if len(caught) < len(pos):
            det.append(f"пропущено инцидентов: {len(pos) - len(caught)} из {len(pos)}")
        if len(good) < len(caught):
            det.append(f"неверный вердикт/уровень/тег: {len(caught) - len(good)}")
        if fp:
            det.append(f"ложных срабатываний: {len(fp)}")
        if extra:
            det.append("группа «Подозрительные» не создана или состав неверен")
        rows.append({"n": n, "pts": t["pts"], "got": round(got, 2), "detail": "; ".join(det) or "OK"})
    total = round(sum(r["got"] for r in rows), 2)
    return {"rows": rows, "total": total, "max": 20}


# =========================================================================== state / API
def _new():
    return {"started": time.time(), "perimeter": {"mail_domain": "", "trusted_name": "", "trusted": [], "excluded": []},
            "groups": {}, "policies": [], "practice": None, "result": None}


def _load():
    try:
        return json.loads(STATE.read_text())
    except Exception:
        return None


def _save(s):
    DIR.mkdir(parents=True, exist_ok=True)
    t = STATE.with_suffix(".tmp"); t.write_text(json.dumps(s, ensure_ascii=False)); t.replace(STATE)


def _err(m, code=400):
    return JSONResponse({"error": m}, status_code=code)


def _pub(s):
    return {"perimeter": s["perimeter"], "groups": s["groups"], "policies": s["policies"], "practice": s.get("practice"),
            "result": s.get("result"), "started": s["started"]}


@router.get("/info")
def info():
    s = _load()
    try:
        hist = json.loads(HISTORY.read_text())
    except Exception:
        hist = []
    return {"tasks": TASKS, "people": [{"login": p[0], "name": p[1], "dept": p[2], "title": p[3], "mail": f"{p[0]}@{DOMAIN}"} for p in PEOPLE],
            "channels": CHANNELS, "levels": LEVELS, "verdicts": VERDICTS, "depts": sorted({p[2] for p in PEOPLE}),
            "active": bool(s), "history": hist[-10:][::-1]}


@router.post("/start")
def start():
    with _lock:
        s = _new(); _save(s)
    return _pub(s)


@router.get("/state")
def state():
    s = _load()
    return _pub(s) if s else _err("Модуль не начат", 409)


def _edit(fn):
    with _lock:
        s = _load()
        if not s:
            return _err("Модуль не начат", 409)
        if s.get("result"):
            return _err("Модуль сдан — изменения не принимаются")
        try:
            fn(s)
        except ValueError as e:
            return _err(str(e))
        _save(s)
        return _pub(s)


@router.put("/perimeter")
async def perimeter(request: Request):
    b = await request.json()

    def fn(s):
        s["perimeter"] = {"mail_domain": str(b.get("mail_domain", ""))[:100].strip(),
                          "trusted_name": str(b.get("trusted_name", ""))[:100],
                          "trusted": [x.strip() for x in b.get("trusted", []) if str(x).strip()][:20],
                          "excluded": [x.strip() for x in b.get("excluded", []) if str(x).strip()][:20]}
    return _edit(fn)


@router.put("/groups")
async def groups(request: Request):
    b = await request.json()

    def fn(s):
        g = b.get("groups", {})
        if not isinstance(g, dict) or len(g) > 20:
            raise ValueError("Неверный формат групп")
        for name, mem in g.items():
            bad = [m for m in mem if m not in P]
            if bad:
                raise ValueError("Нет таких сотрудников: " + ", ".join(bad))
        s["groups"] = {str(k)[:60]: list(dict.fromkeys(v)) for k, v in g.items()}
    return _edit(fn)


@router.put("/policies")
async def policies(request: Request):
    b = await request.json()

    def fn(s):
        pols = b.get("policies", [])
        if not isinstance(pols, list) or len(pols) > 30:
            raise ValueError("Не больше 30 политик")
        clean = []
        for p in pols:
            if not str(p.get("name", "")).strip():
                raise ValueError("У политики должно быть название")
            if p.get("verdict") not in VERDICTS or p.get("level") not in LEVELS:
                raise ValueError(f"{p.get('name')}: выберите вердикт и уровень")
            if not p.get("channels") or any(c not in CHANNELS for c in p["channels"]):
                raise ValueError(f"{p.get('name')}: выберите каналы")
            if p.get("regex"):
                try:
                    re.compile(p["regex"])
                except re.error as e:
                    raise ValueError(f"{p.get('name')}: ошибка в регулярном выражении — {e}")
            try:
                task = int(p.get("task") or 0)
            except ValueError:
                task = 0
            clean.append({"name": str(p["name"])[:80], "task": task, "channels": p["channels"], "dest": p.get("dest", "any"),
                          "sites": str(p.get("sites", ""))[:300], "senders": p.get("senders", {"type": "any"}),
                          "exclude_dept": str(p.get("exclude_dept", ""))[:40],
                          "terms": [str(t)[:80] for t in p.get("terms", []) if str(t).strip()][:30], "regex": str(p.get("regex", ""))[:300],
                          "file_ext": str(p.get("file_ext", ""))[:100], "verdict": p["verdict"], "level": p["level"], "tag": str(p.get("tag", ""))[:60]})
        s["policies"] = clean
    return _edit(fn)


@router.post("/practice")
def practice():
    """Test run: a practice traffic stream. Shows what the policies did - like the event list of a real DLP console."""
    s = _load()
    if not s:
        return _err("Модуль не начат", 409)
    res = _run(s, _gen("practice-" + str(int(s["started"]))))
    s["practice"] = {"t": time.time(), "events": [{k: v for k, v in e.items() if k not in ("truth", "note")} for e in res]}
    with _lock:
        _save(s)
    return _pub(s)


@router.post("/submit")
def submit():
    """Final run on the hidden generator stream; freezes the module and returns the marking sheet."""
    s = _load()
    if not s:
        return _err("Модуль не начат", 409)
    if s.get("result"):
        return _err("Модуль уже сдан")
    res = _run(s, _gen("final-" + str(int(s["started"])) + "-x"))
    g = _grade(s, res)
    g["review"] = [{k: e[k] for k in ("id", "ch", "from", "to", "text", "files", "truth", "note", "intercepted", "fired")} for e in res]
    s["result"] = g
    with _lock:
        _save(s)
        try:
            h = json.loads(HISTORY.read_text())
        except Exception:
            h = []
        h.append({"t": time.time(), "total": g["total"]})
        HISTORY.write_text(json.dumps(h[-50:], ensure_ascii=False))
    return _pub(s)
