"""Championship end-to-end: an empty attempt scores ~0, a full solution done with REAL shell
commands on the stand scores 100, typical mistakes are caught, the kit and the laptop upload work.

  python champ_playthrough.py <terminal-server> <player-home> <hospital-dir> <flag-seed>
The hospital target must run with the same FLAG_SEED and HOSPITAL_DIR; the terminal server
with HOSPITAL_INTERNAL pointing at it.
"""
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import httpx

BASE, HOME, HDIR, SEED = sys.argv[1:5]
os.environ["FLAG_SEED"] = SEED
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
os.environ["TERM_WORKDIR"] = HOME
from terminal import champ  # noqa: E402  (test reads ground truth; the player never can)

FLAGS = {k: "CLX{" + hashlib.sha256(f"{SEED}:{k}".encode()).hexdigest()[:16] + "}"
         for k in ("web-sqli", "web-idor", "web-traversal", "web-auth", "web-steg", "web-backup")}
passed = failed = 0
c = httpx.Client(base_url=BASE, timeout=60)


def check(name, cond, extra=""):
    global passed, failed
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  [{extra}]"))
    passed, failed = passed + bool(cond), failed + (not cond)


def sh(cmd):
    r = subprocess.run(["bash", "-c", cmd], cwd=HOME + "/champ", capture_output=True, text=True,
                       env={**os.environ, "HOME": HOME})
    if r.returncode:
        raise SystemExit(f"command failed: {cmd}\n{r.stdout}{r.stderr}")
    return r.stdout


def crit(st, cid):
    for m in st["score"]["modules"]:
        for x in m["criteria"]:
            if x["id"] == cid:
                return x
    raise KeyError(cid)


def mod(st, mid):
    return next(m for m in st["score"]["modules"] if m["id"] == mid)


# ------------------------------------------------------------- fresh attempt
st = c.post("/champ/start").json()
check("start: stand created", (Path(HOME) / "champ/srv-web01/etc/ssh/sshd_config").exists())
check("start: evidence created (auth.log, access.log, capture.pcap)",
      all((Path(HOME) / "champ/evidence" / n).exists() for n in ("auth.log", "access.log", "capture.pcap")))
check("start: total is 100 points", st["score"]["max"] == 100, st["score"]["max"])
check("start: hospital target reachable", st["score"]["hospital_online"])
check("empty attempt scores 0", st["score"]["total"] == 0, [(m["id"], m["points"]) for m in st["score"]["modules"]])
check("feedback explains without revealing: A1 shows current value", "yes" in crit(st, "A1")["detail"])

# ------------------------------------------------------------- the PCAP is real (tcpdump parses it)
f = champ.facts()
tcpd = subprocess.run(["bash", "-c", "command -v tcpdump"], capture_output=True).returncode == 0
if tcpd:
    out = subprocess.run(["tcpdump", "-r", HOME + "/champ/evidence/capture.pcap", "-nn", "-A"], capture_output=True, text=True).stdout
    check("pcap: tcpdump decodes DNS of exfil domain", f["exfil_domain"] in out)
    check("pcap: tcpdump shows uploaded file name", f["exfil_file"] in out)
else:
    import struct
    raw = (Path(HOME) / "champ/evidence/capture.pcap").read_bytes()
    check("pcap: valid libpcap header", struct.unpack("<I", raw[:4])[0] == 0xA1B2C3D4)
    check("pcap: contains HTTP upload", f["exfil_file"].encode() in raw)

# ------------------------------------------------------------- investigation answers derived with shell tools
ip = sh("grep 'Accepted password' evidence/auth.log | grep -o 'from [0-9.]*' | awk '{print $2}'").strip()
fails = sh(f"grep 'Failed password' evidence/auth.log | grep -c 'from {ip} '").strip()
user = sh("grep 'Accepted password' evidence/auth.log | awk '{print $9}'").strip()
tm = sh("grep 'Accepted password' evidence/auth.log | awk '{print $3}'").strip()
sha = sh("sha256sum srv-web01/tmp/.cache/u.sh | cut -d' ' -f1").strip()
check("shell-derived answers match ground truth",
      (ip, int(fails), user, tm, sha) == (f["attacker_ip"], f["fails"], f["user"], f["success"], f["script_sha256"]),
      (ip, fails, user, tm))
# wrong answer first, then right
c.post("/champ/answer", json={"task": "C1", "answer": "10.66.0.5"})
check("wrong answer gives 0", crit(c.get("/champ/state").json(), "C1")["points"] == 0)
ans = {"C1": ip, "C2": fails, "C3": user, "C4": tm, "C5": "/var/spool/cron/crontabs/deploy", "C6": sha.upper(),
       "C7": f["exfil_domain"], "C8": f["exfil_file"]}
for k, v in ans.items():
    c.post("/champ/answer", json={"task": k, "answer": v})

# ------------------------------------------------------------- module A: real hardening with shell tools
pub = (Path(HOME) / "champ/keys/admin_ed25519.pub").read_text()
sh("sed -i 's/^PermitRootLogin .*/PermitRootLogin no/; s/^PasswordAuthentication .*/PasswordAuthentication no/' srv-web01/etc/ssh/sshd_config")
sh("cat keys/admin_ed25519.pub > srv-web01/home/admin/.ssh/authorized_keys && chmod 600 srv-web01/home/admin/.ssh/authorized_keys")
# first a WRONG firewall: drops everything (site closed) and forgets ESTABLISHED
(Path(HOME) / "champ/srv-web01/etc/iptables/rules.v4").write_text("*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n")
st = c.get("/champ/state").json()
check("A3 fails while .ssh is 755", not crit(st, "A3")["done"])
check("firewall that blocks everything: A5 (site) fails", not crit(st, "A5")["done"])
check("firewall without ESTABLISHED: A4 fails", not crit(st, "A4")["done"])
(Path(HOME) / "champ/srv-web01/etc/iptables/rules.v4").write_text("*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp --dport 22 -j ACCEPT\n-A INPUT -bogus\nCOMMIT\n")
check("syntax error reported with line number", "строка 4" in crit(c.get("/champ/state").json(), "A4")["detail"])
(Path(HOME) / "champ/srv-web01/etc/iptables/rules.v4").write_text(f"""*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A INPUT -s {f['attacker_ip']}/32 -j DROP
-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT
-A INPUT -s 10.66.0.0/24 -p tcp --dport 22 -j ACCEPT
COMMIT
""")
sh("chmod 700 srv-web01/home/admin/.ssh")
sh("sed -i '/^intern/d' srv-web01/etc/sudoers.d/90-staff")
sh("sed -i '/^telnet$/d; /^vsftpd$/d' srv-web01/etc/services.enabled")
sh("chmod 640 srv-web01/etc/shadow && chmod 750 srv-web01/opt/scripts/backup.sh")
sh("sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS\t90/; s/^PASS_MIN_LEN.*/PASS_MIN_LEN\t12/' srv-web01/etc/login.defs")
sh("cd srv-web01 && tar czf backups/www-2026-12-05.tar.gz var/www/html && cd backups && sha256sum www-2026-12-05.tar.gz > www-2026-12-05.tar.gz.sha256")
# module D on the server: delete only the malicious cron line, quarantine, lock
sh("sed -i '/u\\.sh/d' srv-web01/var/spool/cron/crontabs/deploy")
sh("mkdir -p srv-web01/quarantine && mv srv-web01/tmp/.cache/u.sh srv-web01/quarantine/")
sh("sed -i 's/^deploy:\\$/deploy:!$/' srv-web01/etc/shadow")
st = c.get("/champ/state").json()
check("module A = 25 after real hardening", mod(st, "A")["points"] == 25,
      [(x["id"], x["points"], x["detail"]) for x in mod(st, "A")["criteria"] if not x["done"]])
check("module C = 20 with correct answers (case-insensitive)", mod(st, "C")["points"] == 20,
      [(x["id"], x["detail"]) for x in mod(st, "C")["criteria"] if not x["done"]])
check("D1-D4 done on the server", all(crit(st, i)["done"] for i in ("D1", "D2", "D3", "D4")),
      [(i, crit(st, i)["detail"]) for i in ("D1", "D2", "D3", "D4")])
check("D5 still 0 before fixing the hospital", crit(st, "D5")["points"] == 0)

# ------------------------------------------------------------- module B: flags (B1 with a hint -> half)
r = c.post("/champ/flag", json={"task": "B1", "answer": "CLX{0000000000000000}"}).json()
check("wrong flag rejected", r["correct"] is False)
h = c.post("/champ/hint", json={"task": "B1"}).json()
check("hint returned", bool(h.get("hint")))
for bid, key in [("B1", "web-sqli"), ("B2", "web-idor"), ("B3", "web-traversal"), ("B4", "web-auth"), ("B5", "web-steg"), ("B6", "web-backup")]:
    r = c.post("/champ/flag", json={"task": bid, "answer": FLAGS[key]}).json()
    assert r["correct"], (bid, r)
st = c.get("/champ/state").json()
check("module B = 18 (B1 hint costs 2 of 4)", mod(st, "B")["points"] == 18, mod(st, "B")["points"])

# ------------------------------------------------------------- D5: fix the hospital for real
tok = (Path(HOME) / "champ/keys/hospital_ops.token").read_text().strip()
HOSP = os.environ["HOSP_URL"]
check("ops console rejects a wrong token", httpx.put(HOSP + "/ops/hardening", json={"sqli_parameterized": True},
                                                     headers={"X-Ops-Token": "nope"}).status_code == 401)
check("ops console rejects unknown keys", httpx.put(HOSP + "/ops/hardening", json={"rm_rf": True},
                                                    headers={"X-Ops-Token": tok}).status_code == 400)
r = httpx.put(HOSP + "/ops/hardening", headers={"X-Ops-Token": tok},
              json={"sqli_parameterized": True, "patients_require_owner": True, "download_sandboxed": True,
                    "admin_real_auth": True, "backup_removed": True, "scan_unpublished": True})
check("ops console applies hardening with the token from ~/champ/keys", r.status_code == 200, r.text)
st = c.get("/champ/state").json()
check("D5 = 10 after the hospital is really fixed (re-attack blocked)", crit(st, "D5")["points"] == 10, crit(st, "D5")["detail"])

# ------------------------------------------------------------- E: report
rep = {"summary": f"Подбор пароля к учётке deploy с {f['attacker_ip']}, закрепление через cron, вывод {f['exfil_file']} на {f['exfil_domain']}. Инцидент локализован.",
       "timeline": f"02:40 сканирование сайта; серия неудачных входов; {f['success']} успешный вход deploy; +95 с правка crontab; вывод данных по HTTP.",
       "assets": "srv-web01 (10.66.0.40), учётная запись deploy, выгрузка карт пациентов (учебные данные), сайт больницы.",
       "ioc": f"{f['attacker_ip']}, {f['exfil_domain']}, {f['exfil_ip']}, /tmp/.cache/u.sh sha256 {f['script_sha256']}",
       "actions": "Блокировка IP на файрволе, удаление строки cron, карантин скрипта, блокировка deploy, закрытие уязвимостей сайта.",
       "recs": "Вход только по ключам, ограничение попыток (fail2ban), фильтрация исходящего трафика, мониторинг журналов в SIEM, MFA для администраторов."}
c.post("/champ/report", json=rep)
st = c.get("/champ/state").json()
check("module E = 15 for a complete factual report", mod(st, "E")["points"] == 15,
      [(x["id"], x["points"], x["detail"]) for x in mod(st, "E")["criteria"]])
check("TOTAL = 98 (one hint used)", st["score"]["total"] == 98, st["score"]["total"])

# ------------------------------------------------------------- regressions that must be caught
sh("echo '' > srv-web01/var/spool/cron/crontabs/deploy")
check("D2 fails if the legit backup job was deleted too", not crit(c.get("/champ/state").json(), "D2")["done"])
sh("printf '0 3 * * * /opt/scripts/backup.sh\\n' > srv-web01/var/spool/cron/crontabs/deploy")

# ------------------------------------------------------------- finish freezes the sheet
fin = c.post("/champ/finish").json()
check("finish freezes the scoreboard", fin["score"]["finished"] and fin["score"]["total"] == 98)
sh("sed -i 's/^PermitRootLogin .*/PermitRootLogin yes/' srv-web01/etc/ssh/sshd_config")
check("changes after finish don't alter the sheet", c.get("/champ/state").json()["score"]["total"] == 98)
check("history saved", c.get("/champ/state").json()["history"][0]["total"] == 98)
check("no actions after finish", c.post("/champ/answer", json={"task": "C1", "answer": "x"}).status_code == 400)

# ------------------------------------------------------------- kit + laptop upload
z = zipfile.ZipFile(io.BytesIO(c.get("/champ/kit.zip").content))
names = z.namelist()
check("kit has task, marking scheme, network, evidence, stand, templates",
      all(any(n.endswith(x) for n in names) for x in ("ЗАДАНИЕ.md", "marking_scheme.csv", "network.svg", "evidence/capture.pcap",
                                                       "srv-web01/etc/ssh/sshd_config", "answers.json", "report.md", "keys/admin_ed25519.pub")))
check("kit keeps unix permissions (backup.sh 777 to fix)",
      (z.getinfo("cyberlab-championship/srv-web01/opt/scripts/backup.sh").external_attr >> 16) & 0o777 == 0o777)
check("kit evidence identical to the platform stand (same answers)",
      z.read("cyberlab-championship/evidence/auth.log") == (Path(HOME) / "champ/evidence/auth.log").read_bytes())

c.post("/champ/start")
work = Path(HOME) / "laptop"
if work.exists():
    subprocess.run(["rm", "-rf", str(work)])
work.mkdir()
z.extractall(work)
kd = work / "cyberlab-championship"
for n in kd.rglob("*"):
    zi = z.getinfo("cyberlab-championship/" + str(n.relative_to(kd)) + ("/" if n.is_dir() else ""))
    os.chmod(n, (zi.external_attr >> 16) & 0o777 or 0o644)
subprocess.run(["bash", "-c", "sed -i 's/^PermitRootLogin .*/PermitRootLogin no/' srv-web01/etc/ssh/sshd_config"], cwd=kd, check=True)
(kd / "answers.json").write_text(json.dumps({**{k: "" for k in ans}, "C1": f["attacker_ip"], "C7": f["exfil_domain"]}))
(kd / "report.md").write_text("## Краткое резюме\n\n" + rep["summary"] + "\n\n## Рекомендации\n\n" + rep["recs"] + "\n")
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w:gz") as t:
    for n in ("srv-web01", "answers.json", "report.md"):
        t.add(kd / n, arcname=n)
r = c.post("/champ/upload", content=buf.getvalue())
check("laptop upload accepted", r.status_code == 200 and "отчёт" in r.json().get("message", ""), r.text)
st = c.get("/champ/state").json()
check("upload applied: A1 done, C1+C7 correct, E report parsed",
      crit(st, "A1")["done"] and crit(st, "C1")["done"] and crit(st, "C7")["done"] and st["report"]["summary"].startswith("Подбор"))
evil = io.BytesIO()
with tarfile.open(fileobj=evil, mode="w:gz") as t:
    ti = tarfile.TarInfo("srv-web01/../../escape.txt"); ti.size = 3; t.addfile(ti, io.BytesIO(b"bad"))
c.post("/champ/upload", content=evil.getvalue())
check("path traversal in upload ignored", not (Path(HOME) / "escape.txt").exists() and not (Path(HOME).parent / "escape.txt").exists())
check("pages served", c.get("/championship").status_code == 200 and c.get("/champ/network.svg").status_code == 200)

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
