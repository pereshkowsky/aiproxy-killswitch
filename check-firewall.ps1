<#
  Проверка перед запуском приложений под aiproxy (вызывается из .cmd-ярлыков и из test-killswitch.ps1).
  Код 0 — подтверждено правило или UserGuard, при -RequireCowork также проверен статус службы.
  Код 1 - любое сомнение: запускать нельзя (fail-closed).

  Enabled=True и включённые профили НЕ доказывают защиту: если сторонний файрвол (например,
  «Сетевой экран» Kaspersky) зарегистрировал за собой категорию FIREWALL, Windows не передаёт
  правила в WFP, и в ActiveStore у правила EnforcementStatus=CategoryDisabled/CategoryOff.

  -LiveProbe и -ProbeOnly требуют успешной статической проверки до попыток соединения.
#>
param(
    [string] $RuleName = 'KILLSWITCH aiproxy',
    [string] $UserName = 'aiproxy',
    [switch] $LiveProbe,
    [switch] $ProbeOnly,
    [switch] $CheckIdentity,
    [switch] $RequireCowork,
    [string] $GuardExe = (Join-Path $env:ProgramFiles 'AIProxy User Guard\AIProxyUserGuard.exe'),
    [switch] $NoStatusFile # для самого сторожа: не доверять собственному прошлому вердикту
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'guard-state.ps1')
if ($CheckIdentity -or $LiveProbe -or $ProbeOnly) { Assert-ProxyIdentity }
if ($ProbeOnly) { $LiveProbe = [switch]$true }
$expectedRemote = @('0.0.0.0-126.255.255.255', '128.0.0.0-255.255.255.255',
                    '::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
$problems = New-Object System.Collections.Generic.List[string]
function Fail([string]$m) { $problems.Add($m) }

# ---------------------------------------------------------------- статическая проверка
try {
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
}

# ---------------------------------------------------------------- альтернатива: собственные WFP-фильтры
# Если правило Windows Firewall не применяется (например, «Сетевой экран» Kaspersky включён и держит
# категорию FIREWALL), защиту может давать AIProxyUserGuard.exe (постоянные WFP-фильтры по SID).
# Тогда достаточно, чтобы его самопроверка прошла. Не-админу чтение WFP может быть запрещено -> отказ.
$guardNote = ''
if ($problems.Count -and (Test-Path -LiteralPath $GuardExe)) {
    $guardOut = & $GuardExe check $UserName 2>&1
    $guardCode = $LASTEXITCODE
    if ($LASTEXITCODE -eq 0) {
        $guardNote = "правило Windows Firewall не применяется ($($problems.Count) замечаний), но фильтры UserGuard на месте: $guardOut"
        $problems.Clear()
    } else {
        $guardFail = "UserGuard check: $guardOut (код $LASTEXITCODE)"
        # Не-админ часто не может читать WFP. Тогда доверяем свежему вердикту сторожа (SYSTEM),
        # который сам выполняет ту же проверку с правами администратора.
        $status = Join-Path $env:ProgramData 'AIProxyKillswitch\status.txt'
        $principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
        if (!$NoStatusFile -and $guardCode -eq 5 -and !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            try {
                $acct = [Security.Principal.NTAccount]::new([Environment]::MachineName, $UserName)
                $expectedSid = $acct.Translate([Security.Principal.SecurityIdentifier]).Value
                Assert-RecentState (Get-Content -LiteralPath $status -Raw -Encoding UTF8) $expectedSid
                $guardNote = 'Защиту текущего SID подтвердил сторож (SYSTEM).'
                $problems.Clear()
            } catch { Fail $_.Exception.Message }
        } else { Fail $guardFail }
    }
}

if ($RequireCowork) {
    try { Assert-CoworkReady }
    catch { Fail $_.Exception.Message }
}
if ($problems.Count) {
    $problems | ForEach-Object { Write-Host "КИЛЛСВИТЧ: $_" -ForegroundColor Red }
    exit 1
}
if ($guardNote) { Write-Host "КИЛЛСВИТЧ: $guardNote" -ForegroundColor Green }
else { Write-Host "КИЛЛСВИТЧ: правило '$RuleName' применяется (EnforcementStatus=$esText)" -ForegroundColor Green }
if ($RequireCowork) { Write-Host '[6] Сторож подтвердил фильтр текущей службы Cowork.' }
if ($LiveProbe) {
    try {
        Assert-ProxyIdentity
        . (Join-Path $PSScriptRoot 'network-probes.ps1')
        Test-DirectNetwork
    } catch {
        Write-Host $_.Exception.Message -ForegroundColor Red
        if ($_.Exception.Message -like 'LEAK:*') { exit 1 }
        exit 2
    }
}
exit 0
