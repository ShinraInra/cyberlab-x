@echo off
rem CYBERLAB X без Docker: двойной щелчок
chcp 65001 >nul
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start-local.ps1" %*
