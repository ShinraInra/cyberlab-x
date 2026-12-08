# CYBERLAB X — запуск в один клик: поднимает платформу и открывает браузер.
# Этот файл компилируется в CYBERLAB.exe скриптом tools\build-exe.ps1.
# Windows PowerShell 5.1 turns anything a native command (docker) writes to stderr into a
# terminating NativeCommandError when output is redirected and ErrorActionPreference is Stop.
# Docker prints normal progress ("Volume ... Removing") to stderr, so use Continue and check
# $LASTEXITCODE explicitly instead.
$ErrorActionPreference = "Continue"
if (Test-Path variable:PSNativeCommandUseErrorActionPreference) { $PSNativeCommandUseErrorActionPreference = $false }
$root = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent ([Environment]::GetCommandLineArgs()[0]) }
Set-Location $root

Write-Host "CYBERLAB X — запуск..." -ForegroundColor Cyan
docker info *> $null
if ($LASTEXITCODE -ne 0) {
  Write-Host "Docker Desktop не запущен. Пробую запустить..." -ForegroundColor Yellow
  $dd = "$env:ProgramFiles\Docker\Docker\Docker Desktop.exe"
  if (Test-Path $dd) { Start-Process $dd } else { Write-Host "Установите Docker Desktop: https://www.docker.com/products/docker-desktop/" -ForegroundColor Red; Read-Host "Enter — выход"; exit 1 }
  for ($i = 0; $i -lt 60; $i++) { Start-Sleep 3; docker info *> $null; if ($LASTEXITCODE -eq 0) { break } }
  if ($LASTEXITCODE -ne 0) { Write-Host "Docker так и не запустился." -ForegroundColor Red; Read-Host "Enter — выход"; exit 1 }
}

& powershell -ExecutionPolicy Bypass -File (Join-Path $root "start.ps1")
if ($LASTEXITCODE -ne 0) { Read-Host "Запуск не удался (см. выше). Enter — выход"; exit 1 }

$port = ((Get-Content .env | Where-Object { $_ -match '^ARENA_PORT=' }) -split '=')[1]; if (-not $port) { $port = 8091 }
Start-Process "http://localhost:$port/"
Write-Host "`nОткрыл браузер: http://localhost:$port/  (Расследования: /investigate, War Room: /warroom, Карьера: /career, Арена: /arena)" -ForegroundColor Green
Read-Host "Окно можно закрыть — платформа работает в Docker. Enter — выход"
