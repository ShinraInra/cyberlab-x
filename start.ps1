# CYBERLAB X launcher for Windows (PowerShell + Docker Desktop)
#   powershell -ExecutionPolicy Bypass -File .\start.ps1 [-Zap] [-Stop]
param([switch]$Zap, [switch]$Stop)
# Windows PowerShell 5.1 turns anything a native command (docker) writes to stderr into a
# terminating NativeCommandError when output is redirected and ErrorActionPreference is Stop.
# Docker prints normal progress ("Volume ... Removing") to stderr, so use Continue and check
# $LASTEXITCODE explicitly instead.
$ErrorActionPreference = "Continue"
# PowerShell 7.4+ turns any non-zero exit code from a native command (docker)
# into a terminating error while ErrorActionPreference is Stop. Our docker
# probes (volume inspect on a missing volume, etc.) exit non-zero on purpose,
# so disable that behaviour and rely on $LASTEXITCODE checks instead.
if (Test-Path variable:PSNativeCommandUseErrorActionPreference) { $PSNativeCommandUseErrorActionPreference = $false }
Set-Location $PSScriptRoot

function Fail($m) { Write-Host "[error] $m" -ForegroundColor Red; exit 1 }
if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Fail "Docker is not installed (install Docker Desktop)" }
docker info *> $null; if ($LASTEXITCODE -ne 0) { Fail "Docker Desktop is not running" }
docker compose version *> $null; if ($LASTEXITCODE -ne 0) { Fail "Docker Compose v2 is missing" }

if ($Stop) { docker compose --profile zap stop; exit 0 }

function RandStr { -join ((48..57) + (65..90) + (97..122) | Get-Random -Count 40 | ForEach-Object { [char]$_ }) }
if (-not (Test-Path .env)) {
  $c = Get-Content .env.example
  $c = $c -replace '^JWT_SECRET=.*', "JWT_SECRET=$(RandStr)"
  $c = $c -replace '^LAB_CONTROL_TOKEN=.*', "LAB_CONTROL_TOKEN=$(RandStr)"
  $c = $c -replace '^POSTGRES_PASSWORD=.*', "POSTGRES_PASSWORD=$(RandStr)"
  $c = $c -replace '^ZAP_API_KEY=.*', "ZAP_API_KEY=$(RandStr)"
  $c = $c -replace '^FLAG_SEED=.*', "FLAG_SEED=$(RandStr)"
  $c = $c -replace '^TERM_TOKEN=.*', "TERM_TOKEN=$(RandStr)"
  $c | Set-Content .env -Encoding ascii
  Write-Host "[ok] generated .env with random secrets" -ForegroundColor Green
  # A leftover database volume from a previous install uses an old password that will not
  # match the fresh .env, so reset it (its password is unrecoverable without the old .env).
  # 'docker volume ls' always exits 0 (unlike 'volume inspect'), so no scary red error here.
  $oldVol = docker volume ls -q -f "name=^cyberlabx_pgdata$" 2>$null
  if ($oldVol) {
    Write-Host "[i] Old database from a previous install found; resetting it to match the new secrets." -ForegroundColor Yellow
    docker compose down -v *> $null
  }
}
$profiles = @()
if ($Zap) { $profiles = @("--profile", "zap"); (Get-Content .env) -replace '^ZAP_URL=.*', 'ZAP_URL=http://10.66.0.60:8090' | Set-Content .env -Encoding ascii }

docker compose @profiles up -d --build
if ($LASTEXITCODE -ne 0) { Fail "docker compose failed" }

$port = ((Get-Content .env | Where-Object { $_ -match '^CYBERLAB_PORT=' }) -split '=')[1]; if (-not $port) { $port = 8080 }
Write-Host "waiting for components (up to 180 s)..."
$ok = $false
for ($i = 0; $i -lt 90; $i++) {
  try { $h = Invoke-RestMethod "http://127.0.0.1:$port/api/health" -TimeoutSec 2; if ($h.lab_nodes_online -ge 6) { $ok = $true; break } } catch {}
  Start-Sleep 2
}
if (-not $ok) { docker compose ps; Fail "components did not become healthy - see 'docker compose logs'" }
Write-Host "`n  CYBERLAB X is running" -ForegroundColor Green
Write-Host "  This computer : http://localhost:$port"
$aport = ((Get-Content .env | Where-Object { $_ -match '^ARENA_PORT=' }) -split '=')[1]; if (-not $aport) { $aport = 8091 }
Write-Host "  Learning hub, terminal, War Room, investigations: http://localhost:$aport/" -ForegroundColor Green
Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notmatch '^(127|169\.254|172\.(1[6-9]|2\d|3[01]))\.' } |
  ForEach-Object { Write-Host "  Second computer (LAN): http://$($_.IPAddress):$port" -ForegroundColor Cyan }
Write-Host "  Accounts: red / RedTeam!2026   blue / BlueTeam!2026   admin / Admin!2026"
Write-Host "  Allow inbound TCP $port in Windows Firewall (Private network) for the second computer."
