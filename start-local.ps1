# CYBERLAB X без Docker — запуск на этом компьютере (Windows).
#   powershell -ExecutionPolicy Bypass -File .\start-local.ps1            # авто: WSL Ubuntu, если есть, иначе Windows
#   powershell -ExecutionPolicy Bypass -File .\start-local.ps1 -Native    # принудительно без WSL
#   powershell -ExecutionPolicy Bypass -File .\start-local.ps1 -Wsl       # принудительно через WSL
# Открывает только 127.0.0.1: платформа http://localhost:8091, сайт-мишень http://localhost:8070.
param([switch]$Native, [switch]$Wsl)
$ErrorActionPreference = "Continue"
if (Test-Path variable:PSNativeCommandUseErrorActionPreference) { $PSNativeCommandUseErrorActionPreference = $false }
Set-Location $PSScriptRoot
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
function Say($m) { Write-Host "[cyberlab] $m" -ForegroundColor Green }
function Fail($m) { Write-Host "[ошибка] $m" -ForegroundColor Red; Read-Host "Нажмите Enter"; exit 1 }
$APORT = 8091; $HPORT = 8070

function Test-Port($p) { try { $c = New-Object Net.Sockets.TcpClient; $c.Connect("127.0.0.1", $p); $c.Close(); return $true } catch { return $false } }
foreach ($p in $APORT, $HPORT) {
  if (Test-Port $p) { Fail "Порт $p уже занят. Если запущена Docker-версия — остановите её: docker compose down" }
}

# ---------------------------------------------------------------- 1) WSL (полная версия: chmod, tcpdump, strings…)
$distro = $null
if (-not $Native -and (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
  $list = (wsl.exe -l -q 2>$null) -replace "`0", "" | ForEach-Object { $_.Trim() } | Where-Object { $_ -and $_ -notmatch '^docker-desktop' }
  if ($list) { $distro = @($list)[0] }
}
if ($Wsl -and -not $distro) { Fail "WSL с Linux не найден. Установите: wsl --install -d Ubuntu (от администратора, затем перезагрузка)" }
if ($distro -and -not $Native) {
  Say "Запускаю через WSL ($distro) — полная версия. Окно не закрывайте; остановить: Ctrl+C."
  $here = (wsl.exe -d $distro wslpath -a "$PSScriptRoot" 2>$null | Out-String).Trim()
  if (-not $here) { Fail "Не удалось перевести путь для WSL" }
  wsl.exe -d $distro -- bash -lc "export CYBERLAB_REPO='$here'; tr -d '\r' < '$here/start-local.sh' > /tmp/cyberlab-start.sh && bash /tmp/cyberlab-start.sh"
  exit $LASTEXITCODE
}

# ---------------------------------------------------------------- 2) Windows без WSL
Say "WSL с Linux не найден — запускаю в Windows напрямую."
Write-Host "  Ограничения: права файлов (chmod) в Windows не работают — критерии A3/A10 чемпионата и уроки про права" -ForegroundColor Yellow
Write-Host "  не засчитаются; tcpdump нет. Полная версия: установите Ubuntu (wsl --install -d Ubuntu) и запустите снова." -ForegroundColor Yellow

$py = $null
foreach ($c in @("py -3", "python", "python3")) {
  $exe, $arg = $c.Split(" ", 2)
  if (Get-Command $exe -ErrorAction SilentlyContinue) {
    $v = & $exe $arg -c "import sys;print('%d.%d'%sys.version_info[:2])" 2>$null
    if ($v -and [version]$v -ge [version]"3.11") { $py = @($exe, $arg); break }
  }
}
if (-not $py) { Fail "Нужен Python 3.11+ : https://www.python.org/downloads/ (при установке отметьте 'Add python.exe to PATH')" }

$DATA = Join-Path $env:LOCALAPPDATA "cyberlab-local"
New-Item -ItemType Directory -Force -Path "$DATA\home", "$DATA\hospital" | Out-Null
$VPY = "$DATA\venv\Scripts\python.exe"
if (-not (Test-Path $VPY)) {
  Say "Создаю окружение Python в $DATA\venv"
  if ($py[1]) { & $py[0] $py[1] -m venv "$DATA\venv" } else { & $py[0] -m venv "$DATA\venv" }
  if (-not (Test-Path $VPY)) { Fail "Не удалось создать venv" }
}
Say "Ставлю зависимости (нужен интернет один раз)…"
& $VPY -m pip install -q --disable-pip-version-check -r local\requirements.txt
if ($LASTEXITCODE -ne 0) { Fail "pip install не прошёл" }

$sec = "$DATA\secrets.env"
if (-not (Test-Path $sec)) {
  $t = & $VPY -c "import secrets;print(secrets.token_hex(20))"; $s = & $VPY -c "import secrets;print(secrets.token_hex(20))"
  "TOKEN=$t`nSEED=$s" | Set-Content $sec -Encoding ascii
}
$kv = @{}; Get-Content $sec | ForEach-Object { $a = $_ -split "=", 2; if ($a.Count -eq 2) { $kv[$a[0]] = $a[1].Trim() } }

$git = @("$env:ProgramFiles\Git", "$env:LOCALAPPDATA\Programs\Git") | Where-Object { Test-Path "$_\bin\bash.exe" } | Select-Object -First 1
if ($git) { $env:PATH = "$git\bin;$git\usr\bin;$env:PATH"; $env:TERM_SHELL = "$git\bin\bash.exe"; Say "Терминал: Git Bash ($git)" }
else { Write-Host "  Git Bash не найден — терминал будет PowerShell. Для команд из материалов поставьте Git for Windows: https://git-scm.com/download/win" -ForegroundColor Yellow }

$env:PYTHONUTF8 = "1"; $env:LOCAL_MODE = "1"; $env:OPS_TOKEN = $kv.TOKEN
$env:PORT = "$HPORT"; $env:FLAG_SEED = $kv.SEED; $env:HOSPITAL_DIR = "$DATA\hospital"
$h = Start-Process -FilePath $VPY -ArgumentList "-m uvicorn hospital.app:app --host 127.0.0.1 --port $HPORT --log-level warning --app-dir `"$PSScriptRoot`"" -NoNewWindow -PassThru
$env:TERM_WORKDIR = "$DATA\home"; $env:TERM_TOKEN = $kv.TOKEN; $env:HOSPITAL_INTERNAL = "http://127.0.0.1:$HPORT"; $env:HOSPITAL_URL = "http://localhost:$HPORT"
$env:TERM_BANNER = "CYBERLAB X - локальный режим. Это терминал ВАШЕГО компьютера (папка лаборатории).`r`n"
$t = Start-Process -FilePath $VPY -ArgumentList "-m uvicorn terminal.ptyserver:app --host 127.0.0.1 --port $APORT --log-level warning --app-dir `"$PSScriptRoot`"" -NoNewWindow -PassThru

$ok = $false
for ($i = 0; $i -lt 60; $i++) {
  try { Invoke-WebRequest "http://127.0.0.1:$APORT/healthz" -UseBasicParsing -TimeoutSec 2 | Out-Null
        Invoke-WebRequest "http://127.0.0.1:$HPORT/healthz" -UseBasicParsing -TimeoutSec 2 | Out-Null; $ok = $true; break } catch { Start-Sleep -Milliseconds 700 }
}
if (-not $ok) { Stop-Process -Id $h.Id, $t.Id -Force -ErrorAction SilentlyContinue; Fail "Сервисы не запустились — смотрите сообщения выше" }
Say "Готово. Платформа: http://localhost:$APORT/   Сайт-мишень: http://localhost:$HPORT/"
Say "Рабочая папка терминала: $DATA\home"
Start-Process "http://localhost:$APORT/"
Read-Host "Чтобы остановить лабораторию, нажмите Enter"
Stop-Process -Id $h.Id, $t.Id -Force -ErrorAction SilentlyContinue
Say "Остановлено."
