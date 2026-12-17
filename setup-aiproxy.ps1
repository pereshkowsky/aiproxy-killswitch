#Requires -RunAsAdministrator
<#
  Киллсвитч по IP для Antigravity / Claude и всего, что они запускают.

  Создаёт обычного (НЕ админ) пользователя, которому файрвол Windows запрещает
  любые исходящие соединения, кроме 127.0.0.1 / ::1. Всё, что запущено от этого
  пользователя, выходит в интернет только через прокси Throne (127.0.0.1:2080).
  Прямой выход блокируют фильтры. Loopback остаётся доступен.

  ПЕРЕД ЗАПУСКОМ:
    1. Kaspersky оставьте как есть (включённым). Скрипт включит файрвол Windows
       рядом с ним. Если Kaspersky не даст его включить - скрипт остановится с ошибкой.
    2. Закройте Antigravity.

  ЗАПУСК (Windows PowerShell от администратора):
    powershell -ExecutionPolicy Bypass -File C:\AI-Tools\ai-proxy\setup-aiproxy.ps1

  Можно запускать повторно: ничего не дублирует. Лог: C:\AI-Tools\ai-proxy\logs\
#>
param(
    [ValidateSet('aiproxy')][string] $UserName    = 'aiproxy',
    [ValidateRange(2080,2080)][int] $ProxyPort   = 2080,
    [string[]] $ProjectDirs = @(),
    [string]   $PythonDir   = '',
    [string]   $SourceApp   = "$env:LOCALAPPDATA\Programs\Antigravity",
    [switch]   $SkipAntigravity
)
$ErrorActionPreference = 'Stop'
$here     = Split-Path -Parent $MyInvocation.MyCommand.Path
$logDir   = Join-Path $here 'logs'
if ($here -ne 'C:\AI-Tools\ai-proxy') { throw 'Путь установки должен быть C:\AI-Tools\ai-proxy.' }
. (Join-Path $here 'folder-rights.ps1')
foreach ($d in $ProjectDirs) { Assert-ProjectPath $d $here }
New-Item -ItemType Directory -Force $logDir | Out-Null
Start-Transcript -Path (Join-Path $logDir ("setup-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))) | Out-Null

$ruleName = "KILLSWITCH $UserName"
# Всё, кроме 127.0.0.0/8 и ::1 (LAN тоже закрыта).
$blocked  = @('0.0.0.0-126.255.255.255', '128.0.0.0-255.255.255.255',
              '::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')

function Step($t) { Write-Host "`n== $t" -ForegroundColor Cyan }

try {
# ---------------------------------------------------------------- 1. пользователь
Step "Пользователь $UserName"
$pw   = Read-Host "Пароль для $UserName (новый, если пользователя ещё нет)" -AsSecureString
if (!$pw.Length) { throw 'Пустой пароль не поддерживается.' }
$user = Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue
if (-not $user) {
    $user = New-LocalUser -Name $UserName -Password $pw -PasswordNeverExpires `
                          -AccountNeverExpires -Description 'Network only via local proxy'
    Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $UserName   # Users
    Write-Host "Создан."
} else {
    Set-LocalUser -Name $UserName -PasswordNeverExpires $true
    Write-Host "Уже есть."
}
$sid = $user.SID.Value

$adminsGroup = (Get-LocalGroup -SID 'S-1-5-32-544').Name
if (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID.Value -eq $sid }) {
    throw "$UserName состоит в группе '$adminsGroup'. Уберите его оттуда, иначе процесс от его имени сможет снять киллсвитч."
}

# Скрыть с экрана входа (runas при этом работает).
$k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
if (-not (Test-Path $k)) { New-Item $k -Force | Out-Null }
New-ItemProperty -Path $k -Name $UserName -Value 0 -PropertyType DWord -Force | Out-Null

# ---------------------------------------------------------------- 2. файрвол
Step 'Файрвол Windows + правило киллсвитча'
Set-NetFirewallProfile -All -Enabled True
$off = @(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -ne 'True' })
if ($off) {
    throw ("Профили файрвола всё ещё выключены: " + ($off.Name -join ', ') +
           ". Похоже, Kaspersky не даёт включить файрвол Windows рядом со своим 'Сетевым экраном'. Киллсвитч в таком виде не работает - см. INSTALL.md.")
}
$expectedLocalUser = "D:(A;;CC;;;$sid)"
$existingRules = @(Get-NetFirewallRule -ErrorAction Stop | Where-Object { $_.DisplayName -eq $ruleName })
if ($existingRules.Count -gt 1) {
    throw "Найдено несколько правил '$ruleName'. Правила не изменены; требуется проверка."
}
if ($existingRules.Count -eq 1) {
    $existingRule = $existingRules[0]
    $existingAddresses = @(($existingRule | Get-NetFirewallAddressFilter -ErrorAction Stop).RemoteAddress)
    $existingLocalUser = ($existingRule | Get-NetFirewallSecurityFilter -ErrorAction Stop).LocalUser
    if ("$($existingRule.Enabled)" -ne 'True' -or "$($existingRule.Direction)" -ne 'Outbound' -or
        "$($existingRule.Action)" -ne 'Block' -or "$($existingRule.Profile)" -ne 'Any' -or
        $existingLocalUser -ne $expectedLocalUser -or $existingAddresses.Count -eq 0 -or
        (Compare-Object -ReferenceObject $blocked -DifferenceObject $existingAddresses)) {
        throw "Правило '$ruleName' отличается от ожидаемого. Оно не изменено; требуется проверка."
    }
    Write-Host "Правило '$ruleName' уже существует и соответствует настройкам (SID $sid). Сохранено без изменений."
} else {
    New-NetFirewallRule -DisplayName $ruleName `
        -Description "Пользователь $UserName может ходить только на 127.0.0.1/::1 (прокси Throne)." `
        -Direction Outbound -Action Block -Profile Any `
        -LocalUser $expectedLocalUser -RemoteAddress $blocked | Out-Null
    Write-Host "Правило '$ruleName' создано (SID $sid)."
}
Get-NetFirewallProfile | Format-Table Name, Enabled, DefaultOutboundAction -AutoSize | Out-String | Write-Host

# ---------------------------------------------------------------- 3. доступ к папкам
Step 'Доступ к папкам'
foreach ($d in $ProjectDirs) {
    Grant-ProxyFolder $d $sid 'M'
}
$pyOk = $false
if ($PythonDir -and (Test-Path (Join-Path $PythonDir 'python.exe'))) {
    Assert-ProjectPath $PythonDir $here
    Grant-ProxyFolder $PythonDir $sid 'RX'
    $pyOk = $true
} else {
    if ($PythonDir) { throw 'Проверьте -PythonDir.' }
}

# ---------------------------------------------------------------- 4. профиль + прокси-настройки
Step "Профиль $UserName и настройки прокси"
$cred = [Management.Automation.PSCredential]::new("$env:COMPUTERNAME\$UserName", $pw)
$cfg  = Join-Path $here 'aiproxy-user-config.ps1'
$cfgArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$cfg`"", '-ProxyPort', $ProxyPort)
if ($pyOk) { $cfgArgs += @('-PythonDir', "`"$PythonDir`"") }
$p = Start-Process powershell.exe -Credential $cred -LoadUserProfile -Wait -PassThru `
        -WorkingDirectory 'C:\' -ArgumentList $cfgArgs
if ($p.ExitCode -ne 0) { throw "aiproxy-user-config.ps1 завершился с кодом $($p.ExitCode) (см. logs\user-config-*.log)" }

$profilePath = (Get-CimInstance Win32_UserProfile | Where-Object { $_.SID -eq $sid }).LocalPath
if (-not $profilePath) { throw "Не нашёл профиль $UserName" }
Write-Host "Профиль: $profilePath"

# ---------------------------------------------------------------- 5. копия Antigravity
$agDest = Join-Path $profilePath 'AppData\Local\Programs\Antigravity'
if (-not $SkipAntigravity) {
    Step 'Копия Antigravity в профиль aiproxy'
    if (Get-Process Antigravity -ErrorAction SilentlyContinue) {
        Write-Warning 'Antigravity запущен - закройте его, иначе часть файлов может не скопироваться.'
    }
    if (Test-Path (Join-Path $SourceApp 'Antigravity.exe')) {
        robocopy $SourceApp $agDest /E /XJ /R:1 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
        if ($LASTEXITCODE -ge 8) { throw "robocopy завершился с кодом $LASTEXITCODE" }
        Write-Host "Скопировано в $agDest"
    } else {
        Write-Warning "Не нашёл $SourceApp\Antigravity.exe - пропускаю."
    }
}

Write-Host 'Профиль подготовлен. До запуска приложений обязательны harden-aiproxy.ps1 и проверки из INSTALL.md.'
} catch {
    Write-Host "ОШИБКА: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host $_.ScriptStackTrace
    exit 1
} finally {
    Stop-Transcript | Out-Null
}
