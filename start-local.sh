#!/usr/bin/env bash
# CYBERLAB X without Docker — Linux, macOS or WSL (Ubuntu on Windows).
# Runs two local services on 127.0.0.1 only:
#   http://localhost:8091  — the platform (championship, Red vs Blue, DLP, SOC, terminal…)
#   http://localhost:8070  — the training hospital website (the lab target)
# Stop with Ctrl+C.
set -u
cd "${CYBERLAB_REPO:-$(dirname "$0")}"
REPO="$(pwd)"
DATA="${CYBERLAB_DATA:-$HOME/.cyberlab-local}"      # keep data on the Linux disk (needed for chmod in WSL)
APORT="${ARENA_PORT:-8091}"; HPORT="${HOSPITAL_PORT:-8070}"
say(){ printf '\033[1;32m[cyberlab]\033[0m %s\n' "$*"; }
die(){ printf '\033[1;31m[ошибка]\033[0m %s\n' "$*"; exit 1; }

PY="$(command -v python3 || true)"; [ -n "$PY" ] || die "Нужен Python 3.11+ (Ubuntu/WSL: sudo apt install python3 python3-venv)"
"$PY" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' || die "Нужен Python 3.11 или новее"

mkdir -p "$DATA/home" "$DATA/hospital"
if [ ! -x "$DATA/venv/bin/python" ]; then
  say "Создаю окружение Python в $DATA/venv"
  "$PY" -m venv "$DATA/venv" 2>/dev/null || die "Не создаётся venv. Ubuntu/WSL: sudo apt install python3-venv  — и запустите снова"
fi
"$DATA/venv/bin/python" -m pip install -q --disable-pip-version-check -r local/requirements.txt || die "pip install не прошёл (нужен интернет один раз)"

missing=""; for t in curl grep sed awk tar sha256sum nano tcpdump strings file; do command -v "$t" >/dev/null || missing="$missing $t"; done
[ -z "$missing" ] || say "Нет утилит:$missing — часть заданий (PCAP, strings) без них не выполнить. Ubuntu/WSL: sudo apt install -y tcpdump binutils file nano curl"

if [ ! -f "$DATA/secrets.env" ]; then
  tok=$("$PY" -c 'import secrets;print(secrets.token_hex(20))'); seed=$("$PY" -c 'import secrets;print(secrets.token_hex(20))')
  printf 'TOKEN=%s\nSEED=%s\n' "$tok" "$seed" > "$DATA/secrets.env"; chmod 600 "$DATA/secrets.env"
fi
. "$DATA/secrets.env"

for p in "$APORT" "$HPORT"; do
  if "$PY" -c "import socket,sys;s=socket.socket();sys.exit(0 if s.connect_ex(('127.0.0.1',$p))==0 else 1)"; then
    die "Порт $p уже занят (может, лаборатория уже запущена или работает Docker-версия: docker compose down)"
  fi
done

cleanup(){ say "Останавливаю…"; kill $HPID $TPID 2>/dev/null; wait 2>/dev/null; exit 0; }
trap cleanup INT TERM

LOCAL_MODE=1 PORT="$HPORT" OPS_TOKEN="$TOKEN" FLAG_SEED="$SEED" HOSPITAL_DIR="$DATA/hospital" \
  "$DATA/venv/bin/python" -m uvicorn hospital.app:app --host 127.0.0.1 --port "$HPORT" --log-level warning --app-dir "$REPO" &
HPID=$!
LOCAL_MODE=1 TERM_WORKDIR="$DATA/home" TERM_TOKEN="$TOKEN" OPS_TOKEN="$TOKEN" \
  HOSPITAL_INTERNAL="http://127.0.0.1:$HPORT" HOSPITAL_URL="http://localhost:$HPORT" \
  TERM_BANNER=$'CYBERLAB X — локальный режим. Это терминал ВАШЕГО компьютера (папка лаборатории), не изолированный контейнер.\r\n' \
  "$DATA/venv/bin/python" -m uvicorn terminal.ptyserver:app --host 127.0.0.1 --port "$APORT" --log-level warning --app-dir "$REPO" &
TPID=$!

for i in $(seq 1 60); do
  "$PY" -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:$APORT/healthz',timeout=1);urllib.request.urlopen('http://127.0.0.1:$HPORT/healthz',timeout=1)" 2>/dev/null && break
  sleep 0.5
done
URL="http://localhost:$APORT/"
say "Готово. Платформа: $URL   Сайт-мишень: http://localhost:$HPORT/"
say "Данные и рабочая папка терминала: $DATA/home   Остановить: Ctrl+C"
( command -v wslview >/dev/null && wslview "$URL" ) || ( command -v xdg-open >/dev/null && xdg-open "$URL" ) \
  || ( command -v open >/dev/null && open "$URL" ) || ( command -v cmd.exe >/dev/null && cmd.exe /c start "$URL" ) || true
wait
