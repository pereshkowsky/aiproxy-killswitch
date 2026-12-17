<#
  Проверка перед запуском приложений под aiproxy (вызывается из .cmd-ярлыков и из test-killswitch.ps1).
  Код 0 - правило киллсвитча РЕАЛЬНО ПРИМЕНЯЕТСЯ (ActiveStore, EnforcementStatus=Full) и совпадает с ожидаемым.
  Код 1 - любое сомнение: запускать нельзя (fail-closed).

  Enabled=True и включённые профили НЕ доказывают защиту: если сторонний файрвол (например,
  «Сетевой экран» Kaspersky) зарегистрировал за собой категорию FIREWALL, Windows не передаёт
  правила в WFP, и в ActiveStore у правила EnforcementStatus=CategoryDisabled/CategoryOff.

  -LiveProbe : дополнительно (только от имени aiproxy) реально пытается выйти в интернет напрямую
               по TCP (IPv4/IPv6, разные порты) и UDP/DNS. Любой успех = утечка = код 1.
               Это единственное прямое доказательство; статическая проверка - лишь предусловие.
#>
param(
    [string] $RuleName = 'KILLSWITCH aiproxy',
    [string] $UserName = 'aiproxy',
    [switch] $LiveProbe,
    [switch] $ProbeOnly,   # только живая проверка, без статической (для test-killswitch.ps1)
    [string] $GuardExe = (Join-Path $env:ProgramFiles 'AIProxy User Guard\AIProxyUserGuard.exe'),
    [switch] $NoStatusFile # для самого сторожа: не доверять собственному прошлому вердикту
)
if ($ProbeOnly) { $LiveProbe = [switch]$true }
$expectedRemote = @('0.0.0.0-126.255.255.255', '128.0.0.0-255.255.255.255',
                    '::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
$problems = New-Object System.Collections.Generic.List[string]
function Fail([string]$m) { $problems.Add($m) }

# ---------------------------------------------------------------- статическая проверка
if (-not $ProbeOnly) { try {
    # 1. Сторонний продукт, забравший у Windows категорию FIREWALL (2)
    try {
        foreach ($p in (New-Object -ComObject HNetCfg.FwProducts)) {
            $cats = @($p.RuleCategories | ForEach-Object { [int]$_ })
            if ($cats -contains 2) {
                Fail "Категорией правил FIREWALL владеет сторонний продукт '$($p.DisplayName)' (categories=$($cats -join ',')). Правила файрвола Windows при этом не применяются."
            }
        }
    } catch { Fail "Не удалось прочитать HNetCfg.FwProducts: $($_.Exception.Message)" }

    # 2. Профили в ActiveStore (действующие значения, с учётом GPO)
    foreach ($pr in @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop)) {
        if ("$($pr.Enabled)" -ne 'True') { Fail "Профиль $($pr.Name) выключен (ActiveStore)" }
        if ("$($pr.AllowLocalFirewallRules)" -eq 'False') { Fail "Профиль $($pr.Name): локальные правила запрещены политикой (AllowLocalFirewallRules=False)" }
    }

    # 3. SID пользователя
    $sid = (New-Object Security.Principal.NTAccount("$env:COMPUTERNAME\$UserName")).Translate([Security.Principal.SecurityIdentifier]).Value
    $expectedLocalUser = "D:(A;;CC;;;$sid)"

    # 4. Правило в ActiveStore
    $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -DisplayName $RuleName -ErrorAction SilentlyContinue)
    if ($rules.Count -ne 1) {
        Fail "В ActiveStore найдено правил '$RuleName': $($rules.Count) (нужно ровно 1)"
    } else {
        $r = $rules[0]
        if ("$($r.Enabled)"   -ne 'True')     { Fail "Enabled=$($r.Enabled)" }
        if ("$($r.Direction)" -ne 'Outbound') { Fail "Direction=$($r.Direction)" }
        if ("$($r.Action)"    -ne 'Block')    { Fail "Action=$($r.Action)" }
        if ("$($r.Profile)"   -ne 'Any')      { Fail "Profile=$($r.Profile)" }
        if ("$($r.PrimaryStatus)" -ne 'OK')   { Fail "PrimaryStatus=$($r.PrimaryStatus) (нужно OK)" }
        $es = @($r.EnforcementStatus)
        $esText = @($es | ForEach-Object { "$_" }) -join ','
        # Значения по профилям. На этой машине применённое правило даёт 'Enforced'
        # (документация WMI называет это Full=1); 'ProfileInactive' = профиль сейчас не активен (Domain).
        # Нужно: хотя бы одно Enforced и ничего, кроме Enforced/ProfileInactive.
        $okEnforced = @('Enforced', 'Full', '1')
        $okIdle     = @('ProfileInactive', 'InactiveProfile', '5')
        $esOk = $false
        foreach ($v in $es) {
            if ($okEnforced -contains "$v") { $esOk = $true }
            elseif ($okIdle -notcontains "$v") { $esOk = $false; break }
        }
        if (-not $esOk) { Fail "EnforcementStatus=$esText (нужно Enforced): правило НЕ применяется" }

        $lu = ($r | Get-NetFirewallSecurityFilter -ErrorAction Stop).LocalUser
        if ("$lu" -ne $expectedLocalUser) { Fail "LocalUser='$lu', ожидалось '$expectedLocalUser'" }
        $af = $r | Get-NetFirewallAddressFilter -ErrorAction Stop
        $ra = @($af.RemoteAddress)
        if ($ra.Count -ne $expectedRemote.Count -or (Compare-Object $expectedRemote $ra)) { Fail "RemoteAddress=$($ra -join ', ')" }
        if ("$(@($af.LocalAddress) -join ',')" -ne 'Any') { Fail "LocalAddress=$(@($af.LocalAddress) -join ',') (нужно Any)" }
        $prog = ($r | Get-NetFirewallApplicationFilter -ErrorAction Stop).Program
        if ("$prog" -ne 'Any') { Fail "Program=$prog (нужно Any)" }
        $pf = $r | Get-NetFirewallPortFilter -ErrorAction Stop
        if ("$($pf.Protocol)" -ne 'Any') { Fail "Protocol=$($pf.Protocol) (нужно Any)" }
        $it = ($r | Get-NetFirewallInterfaceTypeFilter -ErrorAction Stop).InterfaceType
        if ("$it" -ne 'Any') { Fail "InterfaceType=$it (нужно Any)" }
    }
} catch {
    Fail "Не удалось прочитать состояние файрвола: $($_.Exception.Message)"
} }

# ---------------------------------------------------------------- альтернатива: собственные WFP-фильтры
# Если правило Windows Firewall не применяется (например, «Сетевой экран» Kaspersky включён и держит
# категорию FIREWALL), защиту может давать AIProxyUserGuard.exe (постоянные WFP-фильтры по SID).
# Тогда достаточно, чтобы его самопроверка прошла. Не-админу чтение WFP может быть запрещено -> отказ.
$guardNote = ''
if (-not $ProbeOnly -and $problems.Count -and (Test-Path -LiteralPath $GuardExe)) {
    $guardOut = & $GuardExe check $UserName 2>&1
    if ($LASTEXITCODE -eq 0) {
        $guardNote = "правило Windows Firewall не применяется ($($problems.Count) замечаний), но фильтры UserGuard на месте: $guardOut"
        $problems.Clear()
    } else {
        $guardFail = "UserGuard check: $guardOut (код $LASTEXITCODE)"
        # Не-админ часто не может читать WFP. Тогда доверяем свежему вердикту сторожа (SYSTEM),
        # который сам выполняет ту же проверку с правами администратора.
        $status = Join-Path $env:ProgramData 'AIProxyKillswitch\status.txt'
        $fresh = $false
        if (-not $NoStatusFile -and (Test-Path -LiteralPath $status)) {
            $parts = (Get-Content -LiteralPath $status -Raw).Trim() -split ' ', 2
            try { $age = ((Get-Date).ToUniversalTime() - [datetime]::Parse($parts[1], $null, [Globalization.DateTimeStyles]::RoundtripKind).ToUniversalTime()).TotalSeconds } catch { $age = 1e9 }
            $fresh = ($parts[0] -eq 'OK' -and $age -ge 0 -and $age -le 60)
        }
        if ($fresh) {
            $guardNote = "правило Windows Firewall не применяется, UserGuard не-админу не прочитать, но сторож (SYSTEM) $([int]$age) с назад подтвердил защиту"
            $problems.Clear()
        } else { Fail $guardFail }
    }
}

# ---------------------------------------------------------------- живая проверка (от aiproxy)
if ($LiveProbe) {
    if ($env:USERNAME -ne $UserName) {
        Fail "-LiveProbe имеет смысл только от имени $UserName (сейчас $env:USERNAME)"
    } else {
        $targets = @(@('1.1.1.1', 443), @('1.1.1.1', 80), @('8.8.8.8', 853), @('9.9.9.9', 8443),
                     @('2606:4700:4700::1111', 443))
        foreach ($t in $targets) {
            $ip = [Net.IPAddress]::Parse($t[0])
            $c = New-Object Net.Sockets.TcpClient($ip.AddressFamily)
            try {
                $ar = $c.BeginConnect($ip, [int]$t[1], $null, $null)
                if ($ar.AsyncWaitHandle.WaitOne(3000) -and $c.Connected) { Fail "УТЕЧКА: прямое TCP-соединение с $($t[0]):$($t[1]) установлено" }
            } catch { } finally { $c.Close() }
        }
        $u = New-Object Net.Sockets.UdpClient
        try {
            $u.Client.ReceiveTimeout = 3000
            [byte[]]$q = 0x5A,0xA5,1,0,0,1,0,0,0,0,0,0,7,101,120,97,109,112,108,101,3,99,111,109,0,0,1,0,1
            [void]$u.Send($q, $q.Length, '1.1.1.1', 53)
            $ep = New-Object Net.IPEndPoint ([Net.IPAddress]::Any, 0)
            $resp = $u.Receive([ref]$ep)
            # Любой полученный ответ считаем утечкой; дополнительно пишем, валиден ли он.
            $valid = ($resp.Length -ge 12 -and $resp[0] -eq 0x5A -and $resp[1] -eq 0xA5)
            Fail "УТЕЧКА: получен UDP-ответ от $ep (ID совпал: $valid)"
        } catch { } finally { $u.Close() }
    }
}

if ($problems.Count) {
    $problems | ForEach-Object { Write-Host "КИЛЛСВИТЧ: $_" -ForegroundColor Red }
    exit 1
}
if ($guardNote) { Write-Host "КИЛЛСВИТЧ: $guardNote" -ForegroundColor Green }
elseif (-not $ProbeOnly) { Write-Host "КИЛЛСВИТЧ: правило '$RuleName' применяется (EnforcementStatus=$esText)" -ForegroundColor Green }
if ($LiveProbe) { Write-Host 'КИЛЛСВИТЧ: прямые TCP (IPv4/IPv6, 80/443/853/8443) и UDP/DNS заблокированы' -ForegroundColor Green }
exit 0
