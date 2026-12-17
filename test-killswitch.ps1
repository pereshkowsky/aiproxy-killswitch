<#
  Проверка киллсвитча. Запускать ОТ ИМЕНИ aiproxy ('Проверка киллсвитча.cmd').
  Ожидается:
    [1] прямое TCP-соединение       -> ЗАБЛОКИРОВАНО
    [2] прямой DNS-запрос (UDP 53)  -> ЗАБЛОКИРОВАНО
    [3] через прокси                -> работает, показывает IP прокси
    [4] без ключей (через HTTPS_PROXY из окружения) -> IP прокси
    [5] процессы Claude/Antigravity и от чьего имени они запущены
  Потом закройте Throne и запустите ещё раз: [3] и [4] тоже должны упасть.
  Лог: C:\AI-Tools\ai-proxy\logs\test-*.log
#>
param([int]$ProxyPort = 2080)
$logDir = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'logs'
try { Start-Transcript -Path (Join-Path $logDir ("test-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))) | Out-Null } catch {}

$proxy = "http://127.0.0.1:$ProxyPort"
$ok = $true
Write-Host "Пользователь: $env:USERDOMAIN\$env:USERNAME   $(Get-Date)"
Write-Host "HTTPS_PROXY=$env:HTTPS_PROXY`n"
if ($env:USERNAME -ne 'aiproxy') { Write-Host 'ВНИМАНИЕ: запущено от основного пользователя, а не от aiproxy - тест бессмысленен.' -ForegroundColor Red }

# [0] файрвол Windows включён и правило на месте
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'check-firewall.ps1')
if ($LASTEXITCODE -eq 0) { Write-Host "[0] Правило применяется (ActiveStore: EnforcementStatus=Enforced, параметры совпадают)" -ForegroundColor Green }
else { Write-Host "[0] Правило НЕ применяется или не совпадает (см. выше). Сеть ниже проверяется всё равно." -ForegroundColor Red; $ok = $false }

# [1] напрямую, мимо всех прокси
$out = & curl.exe -s -m 8 --noproxy '*' https://api.ipify.org 2>&1
if ($LASTEXITCODE -eq 0 -and $out) {
    Write-Host "[1] НАПРЯМУЮ ПРОШЛО: $out  <- УТЕЧКА, правило не работает" -ForegroundColor Red; $ok = $false
} else {
    Write-Host "[1] Напрямую: заблокировано (curl код $LASTEXITCODE)" -ForegroundColor Green
}

# [2] сырой DNS-запрос к 1.1.1.1 по UDP
$udp = New-Object Net.Sockets.UdpClient
try {
    $udp.Client.ReceiveTimeout = 3000
    [byte[]]$q = 0x12,0x34,1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1   # A example.com
    [void]$udp.Send($q, $q.Length, '1.1.1.1', 53)
    $ep = New-Object Net.IPEndPoint ([Net.IPAddress]::Any, 0)
    [void]$udp.Receive([ref]$ep)
    Write-Host "[2] UDP/DNS НАПРЯМУЮ ПРОШЁЛ  <- УТЕЧКА" -ForegroundColor Red; $ok = $false
} catch {
    Write-Host "[2] UDP/DNS напрямую: заблокировано" -ForegroundColor Green
} finally { $udp.Close() }

# [2b] расширенная прямая проверка: IPv6, порты не 443 (в т.ч. не перехватываемые веб-защитой), UDP с проверкой ответа
& powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'check-firewall.ps1') -ProbeOnly
if ($LASTEXITCODE -eq 0) { Write-Host "[2b] Прямые TCP IPv4/IPv6 (80/443/853/8443) и UDP: заблокированы" -ForegroundColor Green }
else { Write-Host "[2b] Есть прямой выход (см. строки КИЛЛСВИТЧ выше)  <- УТЕЧКА" -ForegroundColor Red; $ok = $false }

# [3] через Throne явно
$out = & curl.exe -s -m 15 -x $proxy https://api.ipify.org 2>&1
if ($LASTEXITCODE -eq 0 -and $out) {
    Write-Host "[3] Через прокси: IP = $out  (должен быть IP прокси, не ваш)" -ForegroundColor Green
} else {
    $code3 = $LASTEXITCODE
    Write-Host "[3] Через прокси не вышло (curl код $code3). Throne запущен? Порт $ProxyPort?" -ForegroundColor Yellow
    # Код 35 у curl.exe (Schannel) часто означает: не удалось проверить отзыв сертификата,
    # потому что CRL/OCSP-запрос Windows идёт НАПРЯМУЮ и упирается в киллсвитч. Проверяем это.
    $out = & curl.exe -s -S -m 15 --ssl-revoke-best-effort -x $proxy https://api.ipify.org 2>&1
    if ($LASTEXITCODE -eq 0 -and $out) {
        Write-Host "[3r] С --ssl-revoke-best-effort через прокси: IP = $out  => мешала только проверка отзыва (CRL/OCSP напрямую заблокирован)" -ForegroundColor Yellow
    } else {
        Write-Host "[3r] И с --ssl-revoke-best-effort не вышло: $out (код $LASTEXITCODE)" -ForegroundColor Yellow
    }
    $out = & curl.exe -s -S -m 15 -v -x $proxy https://api.ipify.org 2>&1 | Select-String -Pattern 'schannel|SEC_E|CRYPT_E|revocation|CONNECT|HTTP/1' | Select-Object -First 8
    $out | ForEach-Object { Write-Host "     $_" }
}

# [4] через переменные окружения
$out = & curl.exe -s -m 15 https://api.ipify.org 2>&1
Write-Host ("[4] curl без ключей (HTTPS_PROXY): " + $(if ($LASTEXITCODE -eq 0) { $out } else { "ошибка $LASTEXITCODE" }))
if ($LASTEXITCODE -ne 0) {
    $out = & curl.exe -s -m 15 --ssl-revoke-best-effort https://api.ipify.org 2>&1
    Write-Host ("[4r] то же с --ssl-revoke-best-effort: " + $(if ($LASTEXITCODE -eq 0) { $out } else { "ошибка $LASTEXITCODE" }))
}

# [5] от чьего имени работают приложения (N/A = чужой процесс, т.е. НЕ aiproxy)
Write-Host "`n[5] Процессы:"
foreach ($img in 'claude.exe', 'Antigravity.exe', 'language_server.exe') {
    $rows = tasklist /v /fo csv /nh /fi "imagename eq $img" 2>$null | Where-Object { $_ -like '"*' } |
            ForEach-Object { $c = $_ | ConvertFrom-Csv -Header Image, PID, Session, SessNum, Mem, Status, User, CPU, Title; "{0} pid={1} user={2}" -f $c.Image, $c.PID, $c.User }
    if ($rows) { $rows | ForEach-Object { Write-Host "    $_" } } else { Write-Host "    $img - не запущен" }
}
Write-Host '    (свои процессы видны как ...\aiproxy; процессы основного пользователя - как N/A)'

# [6] Cowork: вердикт сторожа (SYSTEM) по WFP-фильтру cowork-svc.exe. Не-админ сам WFP не прочитает.
$cs = Join-Path $env:ProgramData 'AIProxyKillswitch\cowork-status.txt'
if (Test-Path -LiteralPath $cs) {
    $p = (Get-Content -LiteralPath $cs -Raw).Trim() -split ' ', 3
    try { $age = [int]((Get-Date).ToUniversalTime() - [datetime]::Parse($p[1], $null, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()).TotalSeconds } catch { $age = -1 }
    if ($p[0] -eq 'OK' -and $age -ge 0 -and $age -le 120) {
        Write-Host "`n[6] Cowork: фильтр подтверждён сторожем $age с назад ($($p[2]))" -ForegroundColor Green
    } else {
        Write-Host "`n[6] Cowork: НЕ подтверждён ($($p -join ' ')). Сторож гасит службу Cowork, пока фильтр не встанет." -ForegroundColor Red
        $ok = $false
    }
} else {
    Write-Host "`n[6] Cowork: нет $cs - сторож с защитой Cowork не установлен, Cowork НЕ защищён" -ForegroundColor Red
    $ok = $false
}

Write-Host ""
if ($ok) { Write-Host 'КИЛЛСВИТЧ РАБОТАЕТ.' -ForegroundColor Green }
else     { Write-Host 'КИЛЛСВИТЧ НЕ РАБОТАЕТ - не запускайте приложения под aiproxy, пока не разберётесь.' -ForegroundColor Red }
try { Stop-Transcript | Out-Null } catch {}
