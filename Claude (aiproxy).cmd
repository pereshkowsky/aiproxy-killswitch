@echo off
chcp 65001 >nul
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\AI-Tools\ai-proxy\check-firewall.ps1" -RuleName "KILLSWITCH aiproxy"
if errorlevel 1 (echo. & echo Запуск отменён: киллсвитч не активен. & pause & exit /b 1)
runas /user:%COMPUTERNAME%\aiproxy /savecred "powershell -NoProfile -WindowStyle Hidden -Command & 'C:\Users\aiproxy\AppData\Local\Microsoft\WindowsApps\claude-desktop.exe' --proxy-server=http://127.0.0.1:2080"
