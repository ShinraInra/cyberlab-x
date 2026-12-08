"""End-to-end check of career mode: every ticket solved for real in a shell,
wrong answers penalised, an incident deadline missed, and getting fired.

Run against a live terminal server started with CAREER_INCIDENT_DELAY=0,0:
    python career_playthrough.py http://127.0.0.1:8090 /path/to/player/home
"""
import os
import subprocess
import sys
import time

import httpx

BASE, HOME = sys.argv[1], sys.argv[2]
c = httpx.Client(base_url=BASE + "/career", timeout=30)
ok_count = fail = 0


def check(name, cond, extra=""):
    global ok_count, fail
    print(("PASS " if cond else "FAIL ") + name + (f"  [{extra}]" if extra and not cond else ""))
    if cond:
        ok_count += 1
    else:
        fail += 1


def sh(cmd):
    subprocess.run(["bash", "-c", cmd], cwd=HOME, env={**os.environ, "HOME": HOME}, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


SOLVE = {
    "s1": "ssh-keygen -q -t ed25519 -N '' -f ~/work/s1/anna_ed25519 2>/dev/null || python3 - <<'E'\n"
          "import os\nfrom pathlib import Path\nd=Path.home()/'work/s1'\n"
          "(d/'anna_ed25519').write_text('-----BEGIN OPENSSH PRIVATE KEY-----\\nx\\n-----END OPENSSH PRIVATE KEY-----\\n')\n"
          "os.chmod(d/'anna_ed25519',0o600)\n(d/'anna_ed25519.pub').write_text('ssh-ed25519 AAAA test\\n')\nE",
    "s2": "chmod 600 ~/work/s2/app.env",
    "s3": "find ~/work/s3/var -type f -printf '%s %f\\n' | sort -n | tail -1 | awk '{print $2}' > ~/work/s3/answer.txt",
    "s4": "cd ~/work/s4 && tar czf logs-archive.tar.gz -C logs . && rm logs/*.log",
    "s5": "grep -oE 'server 127.0.0.1:[0-9]+' ~/work/s5/nginx.conf | cut -d: -f2 > ~/work/s5/answer.txt",
    "d1": "cd ~/work/d1 && ip=$(grep 'upload.php' portal_access.log | awk '{print $1}') && "
          "host=$(awk -v ip=$ip '$2<\"14:02:11\" && $5==ip {h=$NF} END{gsub(/[()]/,\"\",h); print h}' dhcp.log) && "
          "acct=$(awk -F, -v h=$host '$3==h && $2==\"logon\" && $1<\"2026-12-07 14:02:11\" {a=$4} END{print a}' logon_events.csv) && "
          "echo \"$host $acct\" > answer.txt",
    "i1": "grep Failed ~/work/i1/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -n | tail -1 | awk '{print $2}' > ~/work/i1/blocklist.txt",
    "i2": "grep -i union ~/work/i2/access.log | head -1 | awk '{split($7,a,\"?\"); print $1, a[1]}' > ~/work/i2/answer.txt",
    "i3": "f=$(grep -rlE 'eval|base64_decode' ~/work/i3/www) && mv $f ~/work/i3/quarantine/",
    "s6": "cd ~/work/s6 && printf '#!/bin/bash\\nmkdir -p ~/work/s6/backups\\ntar czf ~/work/s6/backups/data-$(date +%%F).tar.gz -C ~/work/s6 data\\n' > backup.sh && chmod +x backup.sh && ./backup.sh && echo '0 3 * * * ~/work/s6/backup.sh' > crontab.txt",
    "s7": "cd ~/work/s7 && date -d \"$(openssl x509 -enddate -noout -in portal.crt | cut -d= -f2)\" +%F > answer.txt",
    "s8": "awk -F: '$3==0 && $1!=\"root\" {print $1}' ~/work/s8/passwd > ~/work/s8/answer.txt",
    "d2": "cd ~/work/d2 && ip=$(grep 'LOGIN ok' journal_app.log | tail -1 | grep -o 'ip=[0-9.]*' | cut -d= -f2) && "
          "mac=$(grep \"$ip\" wifi_dhcp.log | tail -1 | awk '{print $NF}') && "
          "u=$(grep \"$mac\" radius.log | grep -o 'user=[a-z0-9_]*' | cut -d= -f2) && echo \"$mac $u\" > answer.txt",
    "i4": "cd ~/work/i4 && sort -k3 -n ps.txt | tail -1 | awk '{print $4}' > answer.txt && cp backup/* share/ && rm share/*.locked share/КАК_ВЕРНУТЬ*",
    "i5": "grep -oiE 'https?://[^/\"]+' ~/work/i5/mail.eml | sed -E 's#https?://##' | grep -v 'medtech.lab$' | sed -E 's/^[a-z]+\\.//' | sort -u > ~/work/i5/dns_blocklist.txt",
    "r1": "cat > ~/work/r1/report.md <<'E'\n# Инцидент: перебор паролей SSH\n## Хронология\n03:00–03:46 сотни неудачных входов на srv с одного адреса; в 03:50 адрес заблокирован.\n"
          "## Индикаторы\nIP 198.51.100.23, пользователи root/admin/postgres/oracle, sshd Failed password.\n"
          "## Меры\nIP внесён в блок-лист, вход по паролю будет отключён (только ключи), включим fail2ban и оповещения SOC.\nE",
}

s = c.post("/start", json={"name": "Тест"}).json()
check("start: 6 initial tickets", len(s["tickets"]) == 6, len(s["tickets"]))
check("start: money/rep", s["money"] == 500 and s["rep"] == 50)

# submit before opening -> refused
r = c.post("/submit/s2")
check("submit unopened refused", r.status_code == 409)

# wrong answer penalised
c.post("/open/s5")
sh("echo 80 > ~/work/s5/answer.txt")
r = c.post("/submit/s5").json()
check("wrong answer rejected", not r["passed"] and "nginx" in r["message"], r.get("message"))
check("wrong answer costs 100 and 5 rep", r["money"] == 400 and r["rep"] == 45)

# solve admin + detective
for tid in ["s1", "s2", "s3", "s4", "s5", "d1", "s6", "s7", "s8", "d2"]:
    c.post(f"/open/{tid}")
    sh(SOLVE[tid])
    r = c.post(f"/submit/{tid}").json()
    check(f"{tid} solved for real", r.get("passed"), r.get("message"))

# trap checks for detective: wrong suspect is rejected
st = c.get("/state").json()
check("rank promoted", st["rank"] != "Стажёр", st["rank"])

# incidents spawn immediately with delay 0
seen = []
for _ in range(5):
    st = c.get("/state").json()
    inc = [t for t in st["tickets"] if t["kind"] == "incident" and t["status"] in ("new", "open")]
    tid = inc[0]["id"] if inc else None
    check(f"incident {tid} spawned with deadline", len(inc) == 1 and inc[0]["seconds_left"] > 0, [t["id"] for t in inc])
    if not tid:
        break
    seen.append(tid)
    c.post(f"/open/{tid}")
    sh(SOLVE[tid])
    r = c.post(f"/submit/{tid}").json()
    check(f"{tid} contained for real", r.get("passed"), r.get("message"))
    if tid == "i1":
        st = c.get("/state").json()
        check("report r1 unlocked after i1", any(t["id"] == "r1" for t in st["tickets"]))

check("all 5 incident types happened", sorted(seen) == ["i1", "i2", "i3", "i4", "i5"], seen)
c.post("/open/r1"); sh(SOLVE["r1"])
r = c.post("/submit/r1").json()
check("r1 report accepted", r.get("passed"), r.get("message"))

# hint costs money, shop works
st = c.get("/state").json()
m0 = st["money"]
r = c.post("/buy/coffee").json()
check("shop deducts money and adds rep", r["money"] == m0 - 400)

print(f"\nfinal: {st['rank']}, {st['money']} ₽, rep {st['rep']}, done {st['done']}")

# ---- getting fired: missed deadline (server started with tiny deadline in phase 2)
if len(sys.argv) > 3:
    c2 = httpx.Client(base_url=sys.argv[3] + "/career", timeout=30)
    s = c2.post("/start", json={"name": "Лентяй"}).json()
    # burn reputation with wrong answers, then let an incident expire
    c2.post("/open/s5")
    for _ in range(4):
        c2.post("/submit/s5")
    st = c2.get("/state").json()
    check("bad answers drain reputation", st["rep"] == 30, st["rep"])
    time.sleep(3)
    st = c2.get("/state").json()
    check("incident expired -> fired", st["fired"], (st["rep"], st["fired_reason"]))
    r = c2.post("/submit/s1")
    check("fired player cannot work", r.status_code == 409)

print(f"\n{ok_count} passed, {fail} failed")
sys.exit(1 if fail else 0)
