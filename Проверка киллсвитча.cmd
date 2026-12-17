@echo off
chcp 65001 >nul
runas /user:%COMPUTERNAME%\aiproxy /savecred "powershell -NoExit -NoProfile -ExecutionPolicy Bypass -File C:\AI-Tools\ai-proxy\test-killswitch.ps1 -ProxyPort 2080"
