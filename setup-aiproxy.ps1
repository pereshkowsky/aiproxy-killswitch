#Requires -RunAsAdministrator
<#
  Киллсвитч по IP для Antigravity / Claude и всего, что они запускают.

  Создаёт обычного (НЕ админ) пользователя, которому файрвол Windows запрещает
  любые исходящие соединения, кроме 127.0.0.1 / ::1. Всё, что запущено от этого
  пользователя, выходит в интернет только через прокси Throne (127.0.0.1:2080).
  Throne упал / не запущен -> сети нет совсем.

  ПЕРЕД ЗАПУСКОМ:
    1. Kaspersky оставьте как есть (включённым). Скрипт включит файрвол Windows
       рядом с ним. Если Kaspersky не даст его включить - скрипт остановится с ошибкой.
    2. Закройте Antigravity.

  ЗАПУСК (Windows PowerShell от администратора):
    powershell -ExecutionPolicy Bypass -File C:\AI-Tools\ai-proxy\setup-aiproxy.ps1

  Можно запускать повторно: ничего не дублирует. Лог: C:\AI-Tools\ai-proxy\logs\
#>
param(
    [string]   $UserName    = 'aiproxy',
    [int]      $ProxyPort   = 2080,
    [string[]] $ProjectDirs = @('C:\AI-Tools'),
    # Ваш Python, которым aiproxy будет пользоваться без установки (только чтение).
    [string]   $PythonDir   = "$env:USERPROFILE\.pyenv\pyenv-win\versions\3.12.6",
    [string]   $SourceApp   = "$env:LOCALAPPDATA\Programs\Antigravity",
    [switch]   $SkipAntigravity
)
$ErrorActionPreference = 'Stop'
$here     = Split-Path -Parent $MyInvocation.MyCommand.Path
$logDir   = Join-Path $here 'logs'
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
if ((net localgroup $adminsGroup) -contains $UserName) {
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
           ". Похоже, Kaspersky не даёт включить файрвол Windows рядом со своим 'Сетевым экраном'. Киллсвитч в таком виде не работает - см. AGENT_PROMPT.md, раздел 'Если с Kaspersky несовместимо'.")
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
    if (-not (Test-Path $d)) { Write-Warning "Нет папки $d - пропускаю"; continue }
    icacls $d /grant "${UserName}:(OI)(CI)M" /C /Q | Out-Null
    Write-Host "Изменение разрешено: $d (icacls код $LASTEXITCODE)"
}
$pyOk = $false
if ($PythonDir -and (Test-Path (Join-Path $PythonDir 'python.exe'))) {
    icacls $PythonDir /grant "${UserName}:(OI)(CI)RX" /C /Q | Out-Null
    Write-Host "Только чтение/запуск: $PythonDir (icacls код $LASTEXITCODE)"
    $pyOk = $true
} else {
    Write-Warning "Python не найден в '$PythonDir' - aiproxy будет без него."
}

# ---------------------------------------------------------------- 4. профиль + прокси-настройки
Step "Профиль $UserName и настройки прокси"
$cred = New-Object System.Management.Automation.PSCredential ($UserName, $pw)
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
        robocopy $SourceApp $agDest /MIR /R:1 /W:1 /NFL /NDL /NJH /NJS /NP | Out-Null
        if ($LASTEXITCODE -ge 8) { throw "robocopy завершился с кодом $LASTEXITCODE" }
        Write-Host "Скопировано в $agDest"
    } else {
        Write-Warning "Не нашёл $SourceApp\Antigravity.exe - пропускаю."
    }
}

# ---------------------------------------------------------------- 6. ярлыки запуска
Step 'Ярлыки запуска'
$who   = "$env:COMPUTERNAME\$UserName"
$px    = "--proxy-server=http://127.0.0.1:$ProxyPort"
$ps    = 'powershell -NoExit -NoProfile -ExecutionPolicy Bypass'
$alias = Join-Path $profilePath 'AppData\Local\Microsoft\WindowsApps\claude-desktop.exe'
$launchers = [ordered]@{
    'Проверка киллсвитча.cmd'     = "runas /user:$who /savecred `"$ps -File $here\test-killswitch.ps1 -ProxyPort $ProxyPort`""
    'Терминал (aiproxy).cmd'      = "runas /user:$who /savecred `"$ps`""
    'Установить Claude (aiproxy).cmd' = "runas /user:$who /savecred `"$ps -File $here\install-claude-aiproxy.ps1`""
    'Claude (aiproxy).cmd'        = "runas /user:$who /savecred `"powershell -NoProfile -WindowStyle Hidden -Command & '$alias' $px`""
    'Antigravity (aiproxy).cmd'   = "runas /user:$who /savecred `"$agDest\Antigravity.exe $px`""
}
# Перед запуском приложений: если файрвол Windows выключен (например, его снова
# выключил Kaspersky) или правила нет - не запускать, иначе пойдёт реальный IP.
$guard = "powershell -NoProfile -ExecutionPolicy Bypass -File `"$here\check-firewall.ps1`" -RuleName `"$ruleName`"`r`n" +
         "if errorlevel 1 (echo. & echo Запуск отменён: киллсвитч не активен. & pause & exit /b 1)`r`n"
foreach ($name in $launchers.Keys) {
    $pre  = if ($name -like 'Claude*' -or $name -like 'Antigravity*' -or $name -like 'Терминал*') { $guard } else { '' }
    $body = "@echo off`r`nchcp 65001 >nul`r`n" + $pre + $launchers[$name] + "`r`n"
    [IO.File]::WriteAllText((Join-Path $here $name), $body, (New-Object Text.UTF8Encoding $false))
    Write-Host $name
}

Step 'ГОТОВО'
Write-Host @"
Дальше (Throne должен быть запущен):
  1. 'Проверка киллсвитча.cmd'  - первый раз спросит пароль $UserName и запомнит его.
  2. 'Установить Claude (aiproxy).cmd' - регистрирует уже установленный Claude для $UserName.
  3. 'Claude (aiproxy).cmd' / 'Antigravity (aiproxy).cmd'.
"@ -ForegroundColor Green
}
catch {
    Write-Host "ОШИБКА: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host $_.ScriptStackTrace
    exit 1
}
finally {
    Stop-Transcript | Out-Null
}
