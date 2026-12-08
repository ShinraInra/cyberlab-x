"""War Room end-to-end: plays the ransomware scenario several ways and checks
that the infrastructure really changes and each ending is reachable.

  python warroom_playthrough.py <fast-server> <home-fast> <slow-server> <home-slow>
fast server: WAR_SPREAD=8 WAR_ATTACKER=10 ; slow server: WAR_SPREAD=1 WAR_ATTACKER=2
(each server's TERM_WORKDIR = its home)
"""
import os
import subprocess
import sys
import time

import httpx

FAST, HF, SLOW, HS = sys.argv[1:5]
passed = failed = 0


def check(name, cond, extra=""):
    global passed, failed
    print(("PASS " if cond else "FAIL ") + name + ("" if cond else f"  [{extra}]"))
    passed, failed = passed + bool(cond), failed + (not cond)


def sh(home, cmd, ok=True):
    r = subprocess.run(["bash", "-c", cmd], cwd=home, capture_output=True, text=True,
                       env={**os.environ, "HOME": home, "PATH": home + "/bin:" + os.environ["PATH"]})
    if ok and r.returncode:
        raise SystemExit(f"command failed: {cmd}\n{r.stdout}{r.stderr}")
    return r


def status(st, host):
    return next(h["status"] for h in st["hosts"] if h["id"] == host)


KILL = "for h in {hosts}; do for p in $(infra ps $h | grep kworker_upd | cut -f1); do infra kill $h $p; done; done"

# ------------------------------------------------------------------ A. perfect run -> hidden ending
c = httpx.Client(base_url=FAST + "/warroom", timeout=30)
st = c.post("/start").json()
check("A start: fs01 and ws-buh-02 compromised", status(st, "fs01") == "COMPROMISED" and status(st, "ws-buh-02") == "COMPROMISED")
check("A start: db01 online, auth01 warning", status(st, "db01") == "ONLINE" and status(st, "auth01") == "WARNING")
check("A real files encrypted on fs01", sh(HF, "ls ~/infra/fs01/data | grep -c locked").stdout.strip() == "4")
sh(HF, "infra isolate ws-buh-02 && infra isolate fs01")
sh(HF, KILL.format(hosts="ws-buh-02 fs01"))
sh(HF, "infra disable adm_ivanov")
r = sh(HF, "cd ~/infra/backup01/archives && sha256sum -c SHA256SUMS", ok=False)
check("A nightly fs01 backup fails checksum", "fs01-2026-12-08.tar.gz: FAILED" in r.stdout, r.stdout)
r = sh(HF, "mkdir -p /tmp/_t$$ && tar xzf ~/infra/backup01/archives/fs01-2026-12-08.tar.gz -C /tmp/_t$$", ok=False)
check("A corrupted archive does not extract", r.returncode != 0)
r = sh(HF, "cd ~/infra/backup-offsite/archives && sha256sum -c SHA256SUMS")
check("A offsite backups verify OK", r.stdout.count(": OK") == 2)
sh(HF, "rm -f ~/infra/fs01/data/* && tar xzf ~/infra/backup-offsite/archives/fs01-2026-12-07.tar.gz -C ~/infra/fs01")
st = c.get("/state").json()
check("A fs01 restored -> ISOLATED (clean, still cut off)", status(st, "fs01") == "ISOLATED", status(st, "fs01"))
sh(HF, "infra connect fs01")
st = c.get("/state").json()
check("A fs01 back ONLINE", status(st, "fs01") == "ONLINE", status(st, "fs01"))
check("A auth01 ONLINE after account disabled", status(st, "auth01") == "ONLINE")
c.post("/report", json={"host": "ws-buh-02", "account": "adm_ivanov", "vector": "phishing", "note": "изолировали, восстановили"})
st = c.post("/finish").json()
e = st["ending"]
check("A hidden ending reached", e["id"] == "hidden", (e["id"], e["score"], e["mistakes"]))
check("A score 100", e["score"] == 100, e["points"])
check("A actions recorded in timeline", any("disable adm_ivanov" in a["a"] for a in st["actions"]))

# ------------------------------------------------------------------ C. kill malware but leave the account -> attacker returns
st = c.post("/start").json()
sh(HF, KILL.format(hosts="ws-buh-02 fs01"))
time.sleep(11)
st = c.get("/state").json()
back = [h["id"] for h in st["hosts"] if h["status"] == "COMPROMISED"]
check("C attacker came back via stolen account", back and any("Противник вернулся" in ev["text"] for ev in st["events"]), back)
sh(HF, "infra isolate mail01")
time.sleep(1)
st = c.post("/finish").json()
e = st["ending"]
check("C ending not success", e["id"] in ("fail", "partial"), e["id"])
check("C debrief names the account mistake", any("adm_ivanov" in m for m in e["mistakes"]), e["mistakes"])
check("C debrief names isolated clean service", any("mail01" in m and "изолированными" in m for m in e["mistakes"]), e["mistakes"])

# ------------------------------------------------------------------ B. do nothing -> spreads everywhere, data lost
s = httpx.Client(base_url=SLOW + "/warroom", timeout=30)
s.post("/start")
for _ in range(10):
    time.sleep(1); st = s.get("/state").json()
comp = {h["id"] for h in st["hosts"] if h["status"] == "COMPROMISED"}
check("B ransomware spread across the network", {"db01", "backup01", "portal01", "mail01"} <= comp, comp)
check("B backups on backup01 encrypted", sh(HS, "ls ~/infra/backup01/archives | grep -c locked").stdout.strip() != "0")
check("B employees complain", any("Регистратура" in ev["who"] for ev in st["events"]))
check("B damage grows", st["damage"] > 0)
e = s.post("/finish").json()["ending"]
check("B fail ending", e["id"] == "fail", (e["id"], e["score"]))
check("B lost data reported", any("Безвозвратно" in m for m in e["mistakes"]))

# ------------------------------------------------------------------ D. ransom
s.post("/start")
e = s.post("/ransom").json()["ending"]
check("D ransom ending", e["id"] == "ransom" and e["score"] <= 10, e)
r = s.post("/report", json={"host": "x"})
check("D no actions after ending", r.status_code == 409)

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
