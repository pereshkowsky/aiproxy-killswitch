@echo off
chcp 65001 >nul
cd /d "%SystemRoot%\System32" || exit /b 1
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "C:\AI-Tools\ai-proxy\check-firewall.ps1" -RequireCowork
if errorlevel 1 (echo Запуск отменён: защита не подтверждена. & pause & exit /b 1)
"%SystemRoot%\System32\runas.exe" /user:%COMPUTERNAME%\aiproxy /savecred "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe -WindowStyle Hidden -NoProfile -ExecutionPolicy Bypass -File C:\AI-Tools\ai-proxy\start-app.ps1 -App Claude"
if errorlevel 1 (pause & exit /b 1)
