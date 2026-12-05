# Установка CYBERLAB X

## 1. Требования

**Компьютер 1 — сервер** (на нём запускается всё):

| | Минимум | Рекомендуется |
|---|---|---|
| ОС | Linux, macOS или Windows 10/11 (WSL2) | Linux |
| CPU / RAM | 2 ядра / 4 ГБ | 4 ядра / 8 ГБ (16 ГБ с Wazuh) |
| Диск | 3 ГБ | 6 ГБ (+2 ГБ ZAP, +3 ГБ Wazuh) |
| ПО | Docker Engine 24+ с плагином **Docker Compose v2** (`docker compose`), `curl` | |

**Компьютер 2 — клиент**: только современный браузер (Chrome, Firefox, Edge, Safari). Оба компьютера должны быть в одной локальной сети.

Установка Docker:
- Linux: <https://docs.docker.com/engine/install/> (затем `sudo usermod -aG docker $USER` и перелогиниться)
- macOS / Windows: Docker Desktop <https://docs.docker.com/desktop/>

## 2. Запуск на компьютере-сервере

### Linux / macOS

```bash
cd cyberlab-x
./start.sh
```

### Windows (PowerShell)

```powershell
cd cyberlab-x
powershell -ExecutionPolicy Bypass -File .\start.ps1
```

Что делает скрипт:
1. Проверяет, что Docker и Compose установлены и демон запущен.
2. При первом запуске создаёт `.env` из `.env.example` со **случайными** `JWT_SECRET`, `LAB_CONTROL_TOKEN`, `POSTGRES_PASSWORD`.
3. Собирает образы и запускает контейнеры.
4. Ждёт до 180 с, пока `/api/health` не покажет: БД доступна и **6 из 6** узлов лаборатории онлайн. Если нет — печатает диагностику.
5. Печатает адреса: `http://localhost:8080` и `http://<IP-в-LAN>:8080` для второго компьютера.

Первая сборка занимает 2–5 минут (скачиваются базовые образы и зависимости).

### Опциональные компоненты

```bash
./start.sh --zap      # + OWASP ZAP в сети лаборатории (≈1.5 ГБ образ, 1.5 ГБ RAM)
./start.sh --wazuh    # + Wazuh manager (экспериментально, ≈2 ГБ RAM), см. docs/WAZUH.md
```

## 3. Подключение второго компьютера

1. На компьютере 2 откройте в браузере адрес, который напечатал `start.sh`, например `http://192.168.1.42:8080`.
2. Войдите вторым аккаунтом (`blue` / `BlueTeam!2026`, если первый игрок — `red`).
3. В верхней панели оба игрока должны видеть друг друга онлайн (цветные точки) и зелёный индикатор WebSocket с пингом.

Если страница не открывается:
- Разрешите входящие подключения на порт **8080/TCP** в firewall сервера:
  - Ubuntu: `sudo ufw allow 8080/tcp`
  - Fedora: `sudo firewall-cmd --add-port=8080/tcp --permanent && sudo firewall-cmd --reload`
  - Windows: «Брандмауэр Защитника Windows → Дополнительные параметры → Правила для входящих → Создать правило → Порт 8080 TCP», только для частной сети.
- Убедитесь, что сеть на Windows помечена как «Частная», а не «Общественная».
- Проверьте, что компьютеры в одной подсети и в роутере не включена изоляция клиентов (часто у гостевого Wi-Fi).
- Сменить порт: `CYBERLAB_PORT=9090` в `.env`, затем `./start.sh`.
- Чтобы открыть доступ **только** с самого сервера: `CYBERLAB_BIND=127.0.0.1`.

## 3а. Публичная ссылка через интернет (Cloudflare Tunnel)

Если второй игрок не в вашей сети, можно временно выдать публичную HTTPS-ссылку. Наружу уходит только веб-интерфейс (nginx :8080); контейнеры лаборатории, API и БД по-прежнему недоступны.

**Сначала обязательно**, потому что демо-пароли опубликованы в README:
1. Войдите как `admin` и в **Admin Panel → Users** смените пароли `red`, `blue`, `admin` (или удалите лишних).
2. В `.env` поставьте `ALLOW_REGISTRATION=false`, затем снова запустите `start.ps1` / `./start.sh`.

Запуск туннеля (Windows):

```powershell
winget install --id Cloudflare.cloudflared
cloudflared tunnel --url http://localhost:8080
```

В выводе появится адрес `https://<случайные-слова>.trycloudflare.com` — его и отправьте второму игроку. Ссылка работает, пока открыто окно с `cloudflared` и включён компьютер; при следующем запуске адрес будет другим. Остановить доступ: `Ctrl+C` в этом окне.

На публичном адресе страница входа не показывает подсказку с демо-паролями.

## 4. Управление

```bash
./start.sh status   # состояние контейнеров + health
./start.sh logs     # логи всех сервисов
./start.sh test     # сквозной самотест работающей системы (нужен python3 + httpx)
./start.sh stop     # остановить (данные сохраняются)
./start.sh reset    # удалить контейнеры И все данные (с подтверждением)
```

Самотест (`scripts/smoke_test.py`) играет короткий раунд через публичный API: проверяет авторизацию и роли, реальные SQLi/XSS/утечки/слабый пароль, срабатывание IDS, исправление уязвимости (и что эксплойт после этого **не** работает), firewall/WAF, терминал, отчёты, аудит, WebSocket. Внимание: он завершает текущий раунд.

```bash
pip install httpx websockets
python3 scripts/smoke_test.py http://localhost:8080
```

Тест игровых режимов (Player vs AI за обе стороны, смена роли, Cyber War с двумя WebSocket-игроками, CTF, Replay, результаты, помощник; длится ~4 минуты и завершает текущую игру):

```bash
python3 scripts/game_test.py http://localhost:8080
```

Проверка учебника, заданий дня, достижений, сезона, режима учителя и турнира (создаёт тестовый аккаунт учителя и группу):

```bash
python3 scripts/progress_test.py http://localhost:8080
```

## 5. Проверка компонентов

- `GET /api/health` (без авторизации) — краткий статус: БД, количество узлов онлайн.
- **Admin Panel → Overview → Component health** — подробно: API, PostgreSQL (задержка), WebSocket-клиенты, каждый узел лаборатории (задержка, раунд, принятые события), nmap, ZAP, Wazuh.
- Узлы перепроверяются каждые 5 с; если контейнер перезапустился, backend автоматически заново отправляет ему конфигурацию текущего раунда.

## 6. Учётные записи

При первом старте создаются `red`, `blue`, `admin` с паролями из `.env` (`RED_PASSWORD`, `BLUE_PASSWORD`, `ADMIN_PASSWORD`). После этого:
- каждый игрок меняет пароль в **Settings**;
- админ создаёт/блокирует пользователей и сбрасывает пароли в **Admin Panel → Users**;
- учителя создаёт только админ: **Admin Panel → Users**, роль `teacher`. Учитель создаёт группу и раздаёт ученикам её код, ученики вводят код в разделе «Мой профиль»;
- регистрацию новых игроков можно выключить: `ALLOW_REGISTRATION=false` в `.env`.

Требования к паролю: ≥ 10 символов, заглавные и строчные буквы, цифра. После 8 неудачных входов за 5 минут логин временно блокируется.

## 7. Режим разработки (без Docker, только Linux)

Backend может запустить узлы лаборатории внутри процесса на `127.66.0.X` (смещение портов +20000), с SQLite вместо PostgreSQL:

```bash
cd backend
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
LAB_MODE=embedded LAB_CONTROL_TOKEN=dev-token-0123456789abcdef JWT_SECRET=dev uvicorn app.main:app --port 8000
```

```bash
cd frontend
npm install
npm run dev        # http://localhost:5173, проксирует /api и /ws на :8000
```

Тесты:

```bash
cd backend && python -m pytest -q             # unit-тесты
python3 scripts/smoke_test.py http://127.0.0.1:8000   # сквозной тест против dev-сервера
```

## 8. Частые проблемы

- **`password authentication failed for user "cyberlab"` в логах backend.** Проект скачан в новую папку без старого `.env`, и пароль базы не совпадает. Скопируйте `.env` из старой папки (с заменой) и запустите скрипт снова. Если старого `.env` нет — `docker compose down -v` (удалит аккаунты и прогресс) и запуск заново.

| Симптом | Решение |
|---|---|
| `Docker daemon is not running` | запустите Docker Desktop или `sudo systemctl start docker` |
| `toomanyrequests` при сборке | лимит Docker Hub для анонимных загрузок: `docker login` или подождите |
| Ошибки SSL при `pip install`/`npm ci` за корпоративным прокси | добавьте корпоративный CA в Dockerfile (`COPY ca.crt …` + `PIP_CERT` / `NODE_EXTRA_CA_CERTS`) |
| health: `lab_nodes_online` < 6 | `./start.sh status`, затем `docker compose logs web-01` (или нужный узел) |
| В интерфейсе «Server unreachable» | backend не запущен или перезапускается: `./start.sh logs` |
| Порт 8080 занят | `CYBERLAB_PORT=9090` в `.env` |
| WebSocket «offline» за обратным прокси | прокси должен передавать заголовки `Upgrade`/`Connection` для `/ws` |
