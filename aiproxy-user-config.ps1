<#
  Запускается ОТ ИМЕНИ aiproxy (его вызывает setup-aiproxy.ps1).
  Прописывает прокси, чтобы программы нормально работали через Throne, а не просто
  упирались в файрвол. Утечку предотвращает НЕ этот файл, а правило файрвола.

  Вручную (из 'Терминал (aiproxy).cmd'), если поменяли порт в Throne:
    powershell -ExecutionPolicy Bypass -File C:\AI-Tools\ai-proxy\aiproxy-user-config.ps1 -ProxyPort 2080
#>
param(
    [int]    $ProxyPort = 2080,
    [string] $PythonDir = ''
)
$ErrorActionPreference = 'Stop'
$logDir = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'logs'
try { Start-Transcript -Path (Join-Path $logDir ("user-config-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))) | Out-Null } catch {}

try {
    Write-Host "Пользователь: $env:USERDOMAIN\$env:USERNAME, профиль: $env:USERPROFILE"
    $http = "http://127.0.0.1:$ProxyPort"

    # Переменные окружения: language_server (Go), Claude Code, git, curl, pip, uv, npm, requests, httpx...
    # ALL_PROXY тоже http, а не socks: иначе python-библиотекам нужен PySocks.
    foreach ($n in 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY') {
        [Environment]::SetEnvironmentVariable($n, $http, 'User')
    }
    [Environment]::SetEnvironmentVariable('NO_PROXY', 'localhost,127.0.0.1,::1', 'User')

    # Системный прокси этого пользователя: Electron/Chromium, браузер, PowerShell irm/iwr.
    $k = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    Set-ItemProperty $k -Name ProxyEnable   -Value 1 -Type DWord
    Set-ItemProperty $k -Name ProxyServer   -Value "127.0.0.1:$ProxyPort"
    Set-ItemProperty $k -Name ProxyOverride -Value '<local>'

    # Ваш Python (только чтение). pip install сам уйдёт в --user профиля aiproxy, venv работают.
    if ($PythonDir) {
        $add  = @($PythonDir, (Join-Path $PythonDir 'Scripts'),
                  (Join-Path $env:APPDATA 'Python\Python312\Scripts'))
        $cur  = [Environment]::GetEnvironmentVariable('Path', 'User')
        $list = @($add) + @(($cur -split ';') | Where-Object { $_ -and ($add -notcontains $_) })
        [Environment]::SetEnvironmentVariable('Path', ($list -join ';'), 'User')
        Write-Host "PATH (user): $($list -join ';')"
    }
    # curl.exe (Schannel) проверяет отзыв сертификата через CRL/OCSP НАПРЯМУЮ, мимо прокси,
    # а киллсвитч это блокирует -> ошибка 35. Проверено 2026-12-10: с --ssl-revoke-best-effort всё работает.
    # best-effort = если сервер отзыва недоступен, соединение не обрывается (явно отозванный сертификат всё равно отвергается).
    foreach ($rc in @((Join-Path $env:USERPROFILE '.curlrc'), (Join-Path $env:APPDATA '_curlrc'))) {
        $lines = @(); if (Test-Path $rc) { $lines = @(Get-Content $rc) }
        if ($lines -notcontains 'ssl-revoke-best-effort') {
            [IO.File]::WriteAllLines($rc, [string[]](@($lines) + 'ssl-revoke-best-effort'), (New-Object Text.UTF8Encoding $false))
        }
        Write-Host "curl: $rc -> ssl-revoke-best-effort"
    }
    # Git: то же самое, но только если он настроен на Schannel (у OpenSSL-бэкенда этой проблемы нет).
    if (Get-Command git -ErrorAction SilentlyContinue) {
        $backend = (& git config --get http.sslBackend 2>$null)
        if ("$backend" -eq 'schannel') {
            & git config --global http.schannelCheckRevoke false
            Write-Host 'git: http.sslBackend=schannel -> http.schannelCheckRevoke=false'
        } else { Write-Host "git: sslBackend='$backend' - менять не нужно" }
    }
    Write-Host 'OK'
    exit 0
}
catch {
    Write-Host "ОШИБКА: $($_.Exception.Message)"
    exit 1
}
finally {
    try { Stop-Transcript | Out-Null } catch {}
}
