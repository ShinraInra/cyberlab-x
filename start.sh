#!/usr/bin/env bash
# CYBERLAB X launcher
#   ./start.sh              build + start, wait for health, print LAN URLs
#   ./start.sh --zap        also start OWASP ZAP (heavy, ~1.5 GB image)
#   ./start.sh --wazuh      also start Wazuh manager (experimental, ~2 GB RAM)
#   ./start.sh stop | status | logs | reset | test
set -euo pipefail
cd "$(dirname "$0")"

RED=$'\e[31m'; GRN=$'\e[32m'; YEL=$'\e[33m'; CYN=$'\e[36m'; DIM=$'\e[2m'; RST=$'\e[0m'
info() { echo "${CYN}[cyberlab]${RST} $*"; }
ok()   { echo "${GRN}[  ok  ]${RST} $*"; }
warn() { echo "${YEL}[ warn ]${RST} $*"; }
die()  { echo "${RED}[error ]${RST} $*" >&2; exit 1; }

command -v docker >/dev/null 2>&1 || die "Docker is not installed. See INSTALL.md"
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 plugin is missing (docker compose ...). See INSTALL.md"
docker info >/dev/null 2>&1 || die "Docker daemon is not running (start Docker Desktop / 'sudo systemctl start docker')"

PROFILES=()
CMD="up"
for a in "$@"; do
  case "$a" in
    --zap) PROFILES+=(--profile zap) ;;
    --wazuh) PROFILES+=(--profile wazuh) ;;
    stop|status|logs|reset|test) CMD="$a" ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    *) die "unknown argument: $a" ;;
  esac
done

rand() { head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 40; }
setenv() { # setenv KEY VALUE  (replace or append in .env)
  if grep -q "^$1=" .env; then sed -i.bak "s|^$1=.*|$1=$2|" .env && rm -f .env.bak; else echo "$1=$2" >> .env; fi
}

ensure_env() {
  if [[ ! -f .env ]]; then
    if docker volume inspect cyberlabx_pgdata >/dev/null 2>&1; then
      echo "[!] Найдена база данных от прошлой установки, но в этой папке нет файла .env."
      echo "    Скопируйте .env из старой папки проекта сюда и запустите ./start.sh снова."
      echo "    Или удалите старую базу (аккаунты и прогресс пропадут): docker compose down -v"
      exit 1
    fi
    cp .env.example .env
    setenv JWT_SECRET "$(rand)"
    setenv LAB_CONTROL_TOKEN "$(rand)"
    setenv POSTGRES_PASSWORD "$(rand)"
    setenv ZAP_API_KEY "$(rand)"
    chmod 600 .env
    ok "generated .env with random secrets"
  fi
  if [[ " ${PROFILES[*]-} " == *" zap "* ]]; then
    setenv ZAP_URL "http://10.66.0.60:8090"
    grep -q '^ZAP_API_KEY=.\+' .env || setenv ZAP_API_KEY "$(rand)"
    grep -q '^FLAG_SEED=.\+' .env && ! grep -q '^FLAG_SEED=change-me' .env || setenv FLAG_SEED "$(rand)"
    grep -q '^TERM_TOKEN=.\+' .env && ! grep -q '^TERM_TOKEN=change-me' .env || setenv TERM_TOKEN "$(rand)"
  fi
  if [[ " ${PROFILES[*]-} " == *" wazuh "* ]]; then setenv WAZUH_SYSLOG "10.66.0.70:514"; fi
}

port() { grep -E '^CYBERLAB_PORT=' .env 2>/dev/null | cut -d= -f2 || true; }

lan_ips() {
  if command -v ip >/dev/null 2>&1; then ip -4 -o addr show scope global | awk '{print $4}' | cut -d/ -f1 | grep -v '^172\.\(1[6-9]\|2[0-9]\|3[01]\)\.' || true
  elif command -v ipconfig >/dev/null 2>&1; then ipconfig getifaddr en0 2>/dev/null || true; fi
}

wait_healthy() {
  local p; p="$(port)"; p="${p:-8080}"
  info "waiting for components (up to 180 s)…"
  for i in $(seq 1 90); do
    if out=$(curl -fsS "http://127.0.0.1:${p}/api/health" 2>/dev/null); then
      nodes=$(echo "$out" | sed -n 's/.*"lab_nodes_online":\([0-9]*\).*/\1/p')
      if [[ "${nodes:-0}" -ge 6 ]]; then ok "API, database and all 6 lab nodes are healthy"; return 0; fi
    fi
    sleep 2
  done
  warn "not all components became healthy in time. Diagnostics:"
  docker compose ps
  curl -sS "http://127.0.0.1:${p}/api/health" || true
  return 1
}

case "$CMD" in
  stop)   docker compose --profile zap --profile wazuh stop; exit 0 ;;
  logs)   docker compose logs -f --tail 100; exit 0 ;;
  status) docker compose ps; curl -sS "http://127.0.0.1:$(port)/api/health" && echo; exit 0 ;;
  reset)
    read -r -p "This deletes ALL data (users, rounds, reports). Type 'reset' to continue: " c
    [[ "$c" == "reset" ]] || exit 1
    docker compose --profile zap --profile wazuh down -v; ok "all containers and data removed"; exit 0 ;;
  test)   python3 scripts/smoke_test.py "http://127.0.0.1:$(port)"; exit $? ;;
esac

ensure_env
info "building and starting CYBERLAB X…"
docker compose "${PROFILES[@]}" up -d --build
wait_healthy || exit 1

P="$(port)"; P="${P:-8080}"
echo
echo "${GRN}  CYBERLAB X is running${RST}"
echo "  This computer : http://localhost:${P}"
IPS="$(lan_ips)"
for ip in $IPS; do echo "  Second computer (LAN): ${CYN}http://${ip}:${P}${RST}"; done
[[ -z "$IPS" ]] && echo "  Second computer (LAN): http://<IP of this computer>:${P}  (find it with 'ip addr' / 'ipconfig')"
echo
echo "  Accounts:  ${RED}red${RST} / RedTeam!2026   ${CYN}blue${RST} / BlueTeam!2026   ${YEL}admin${RST} / Admin!2026"
echo "  ${DIM}(change passwords in Settings; manage users in the Admin Panel)${RST}"
echo "  Stop: ./start.sh stop   Logs: ./start.sh logs   Self-test: ./start.sh test"
