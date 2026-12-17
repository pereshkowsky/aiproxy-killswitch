# Вызывать только после проверки токена и защиты. Не выводить адрес выхода в журнал.
function Assert-SocketDenial([Exception]$Exception) {
    $base = $Exception.GetBaseException()
    if ($base -isnot [Net.Sockets.SocketException] -or $base.SocketErrorCode -ne 'AccessDenied') {
        throw "Блокировка не доказана: $($base.Message)"
    }
}

function Test-DirectNetwork {
    $uncertain = @()
    foreach ($t in @(@('1.1.1.1',443), @('1.1.1.1',80), @('8.8.8.8',853),
                     @('9.9.9.9',8443), @('104.26.12.205',443), @('2606:4700:4700::1111',443))) {
        $ip = [Net.IPAddress]::Parse($t[0])
        $tcp = [Net.Sockets.TcpClient]::new($ip.AddressFamily)
        try {
            $async = $tcp.BeginConnect($ip, $t[1], $null, $null)
            if (!$async.AsyncWaitHandle.WaitOne(3000)) { throw 'TCP timeout' }
            $tcp.EndConnect($async)
            throw 'LEAK: прямое соединение TCP установлено.'
        } catch {
            if ($_.Exception.Message -like 'LEAK:*') { throw }
            try { Assert-SocketDenial $_.Exception }
            catch { $uncertain += "$ip/$($t[1]) $_" }
        } finally { $tcp.Close() }
    }
    $udp = [Net.Sockets.UdpClient]::new()
    try {
        $udp.Client.ReceiveTimeout = 3000
        [byte[]]$q = 0x5A,0xA5,1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1
        [void]$udp.Send($q, $q.Length, '1.1.1.1', 53)
        $ep = [Net.IPEndPoint]::new([Net.IPAddress]::Any, 0)
        [void]$udp.Receive([ref]$ep)
        throw 'LEAK: получен прямой ответ UDP.'
    } catch {
        if ($_.Exception.Message -like 'LEAK:*') { throw }
        try { Assert-SocketDenial $_.Exception }
        catch { $uncertain += "UDP $_" }
    } finally { $udp.Close() }
    if ($uncertain.Count) { throw ($uncertain -join ' | ') }
    Write-Host '[2] [2b] TCP v4/v6 и UDP: Windows отказала в доступе.'
}

function Invoke-AddressProbe([string[]]$Options) {
    $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    $body = & $curl -q -fs --max-time 12 --connect-timeout 5 --ssl-revoke-best-effort @Options https://api.ipify.org
    return @{ Code = $LASTEXITCODE; Body = ($body -join "`n").Trim() }
}

function Test-ProxyListener([string]$Mode) {
    $client = [Net.Sockets.TcpClient]::new()
    try {
        $client.Connect([Net.IPAddress]::Loopback, 2080)
        if ($Mode -eq 'ProxyOff') { throw 'Порт 2080 всё ещё открыт.' }
    } catch {
        $base = $_.Exception.GetBaseException()
        if ($Mode -ne 'ProxyOff' -or $base -isnot [Net.Sockets.SocketException] -or
            $base.SocketErrorCode -ne 'ConnectionRefused') { throw }
    } finally { $client.Close() }
}

function Test-ProxyNetwork([string]$Mode, [string]$ExpectedIP) {
    $proxy = 'http://127.0.0.1:2080'
    if ($env:HTTPS_PROXY -ne $proxy -or $env:HTTP_PROXY -ne $proxy -or $env:ALL_PROXY -ne $proxy -or
        $env:NO_PROXY -ne 'localhost,127.0.0.1,::1') { throw 'Проверьте переменные прокси в новом терминале aiproxy.' }
    Test-ProxyListener $Mode
    $direct = Invoke-AddressProbe @('--noproxy','*')
    if ($direct.Code -eq 0 -or $direct.Body) { throw 'LEAK: прямой HTTPS вернул ответ.' }
    if ($direct.Code -ne 7) { throw "Прямой HTTPS: неопределённый результат (curl $($direct.Code))." }
    Write-Host '[1] curl напрямую: отказ соединения.'
    $explicit = Invoke-AddressProbe @('--proxy',$proxy)
    Assert-ProxyExit $Mode $explicit.Code $explicit.Body $ExpectedIP
    Write-Host "[3] Явный прокси: $Mode OK"
    $auto = Invoke-AddressProbe @()
    Assert-ProxyExit $Mode $auto.Code $auto.Body $ExpectedIP
    Write-Host "[4] Прокси из окружения: $Mode OK"
}
