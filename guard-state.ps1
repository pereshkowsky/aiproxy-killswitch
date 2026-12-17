# Общие проверки для стандартного пользователя и защищённой копии сторожа.
function Assert-ProxyIdentity {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $account = [Security.Principal.NTAccount]::new([Environment]::MachineName, 'aiproxy')
    if ($account.Translate([Security.Principal.SecurityIdentifier]) -ne $id.User -or
        $id.Groups.Value -contains 'S-1-5-32-544') {
        throw 'Требуется локальная учётная запись aiproxy без прав администратора.'
    }
}

function Get-CoworkExe {
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Services\CoworkVMService'
    if (!(Test-Path -LiteralPath $path -ErrorAction Stop)) { return $null }
    $image = (Get-ItemProperty -LiteralPath $path -Name ImagePath -ErrorAction Stop).ImagePath
    return ConvertTo-CoworkPath $image
}

function ConvertTo-CoworkPath([string]$Image) {
    $image = [Environment]::ExpandEnvironmentVariables($Image.Trim())
    if ($image -notmatch '^(?:"([^"]+\\cowork-svc\.exe)"|([a-z]:\\.+?\\cowork-svc\.exe))(?:\s|$)') {
        throw 'Неизвестный ImagePath CoworkVMService.'
    }
    $exe = "$($Matches[1])$($Matches[2])"
    if ($exe -notmatch '^[a-z]:\\') { throw 'Нужен локальный путь Cowork.' }
    return $exe
}

function Assert-RecentState([string]$Line, [string]$Expected, [datetime]$Now = [datetime]::UtcNow) {
    $parts = $Line.Trim() -split ' ', 3
    if ($parts.Count -ne 3 -or $parts[0] -cne 'OK' -or !$Expected -or
        $Expected -eq 'no-service' -or $parts[2] -ne $Expected) {
        throw 'Нет подтверждения сторожа для текущего SID или пути службы.'
    }
    $at = [datetime]::ParseExact($parts[1], 'o', [Globalization.CultureInfo]::InvariantCulture,
                                 [Globalization.DateTimeStyles]::RoundtripKind)
    $age = ($Now - $at).TotalSeconds
    if ($at.Kind -ne 'Utc' -or $age -lt 0 -or $age -gt 20) { throw 'Статус сторожа устарел или имеет неверное время.' }
}

function Assert-CoworkReady {
    $exe = Get-CoworkExe
    if (!$exe) { throw 'CoworkVMService отсутствует. Фильтр Cowork не подтверждён.' }
    $file = Join-Path $env:ProgramData 'AIProxyKillswitch\cowork-status.txt'
    Assert-RecentState (Get-Content -LiteralPath $file -Encoding UTF8 -Raw -ErrorAction Stop) $exe
}

function Assert-ProxyExit([string]$Mode, [int]$Code, [string]$Response, [string]$Expected) {
    if ($Mode -eq 'ProxyOff') {
        if ($Code -eq 0 -or $Response) { throw 'LEAK: при выключенном прокси получен ответ.' }
        if ($Code -ne 7) { throw "Не подтверждён отказ соединения с прокси (curl $Code)." }
    } elseif ($Mode -eq 'ProxyOn') {
        if ($Code -ne 0) { throw "Прокси не прошёл проверку (curl $Code)." }
        if (!$Expected -or $Response -cne $Expected) { throw 'LEAK: ответ отличается от ожидаемого IP.' }
    } else { throw 'Неизвестный режим.' }
}

function Assert-ExpectedIPv4([string]$Address) {
    $parsed = [Net.IPAddress]::None
    if (![Net.IPAddress]::TryParse($Address,[ref]$parsed) -or $parsed.ToString() -cne $Address -or
        $parsed.AddressFamily -ne 'InterNetwork' -or [Net.IPAddress]::IsLoopback($parsed) -or
        $parsed.Equals([Net.IPAddress]::Any)) { throw 'Укажите ожидаемый внешний IPv4 сервера прокси.' }
}
