#Requires -RunAsAdministrator
<#
  Укрепление схемы aiproxy. Запускать в Windows PowerShell 5.1 ОТ АДМИНИСТРАТОРА:
    powershell -NoProfile -ExecutionPolicy Bypass -File C:\AI-Tools\ai-proxy\harden-aiproxy.ps1
  Необязательно: -UserGuardBinary C:\AI-Tools\ai-proxy\native\AIProxyUserGuard.exe  (установить WFP-фильтры)

  1. Папка C:\AI-Tools\ai-proxy становится для aiproxy ТОЛЬКО ЧТЕНИЕ (кроме logs\).
     Иначе любой процесс aiproxy (тот же Claude) мог бы подменить скрипты, которые вы потом
     запускаете от администратора, и снять киллсвитч.
  2. (если передан -UserGuardBinary) AIProxyUserGuard.exe -> C:\Program Files\AIProxy User Guard,
     install + check. Это постоянные WFP-фильтры: позволяют держать «Сетевой экран» Kaspersky включённым.
  2b. Cowork: WFP-фильтр для cowork-svc.exe (служба LocalSystem, через неё идёт вся сеть ВМ Cowork):
     всё, кроме loopback, запрещено. Прокси для ВМ берётся из настроек Windows пользователя Claude.
  3. Сторож: копия check-firewall.ps1 + watchdog-aiproxy.ps1 в C:\ProgramData\AIProxyKillswitch
     (писать могут только SYSTEM и Администраторы) и задача Планировщика от SYSTEM при загрузке.
     Сторож также переустанавливает фильтр Cowork после обновлений Claude (путь службы меняется).

  Ничего не удаляет и не ослабляет. Правило 'KILLSWITCH aiproxy' не трогает. Лог: logs\harden-*.log
#>
param(
    [ValidateSet('aiproxy')][string] $UserName = 'aiproxy',
    [string] $UserGuardBinary = '',
    [switch] $SkipFolderAcl,   # не менять права на папку ai-proxy (шаг 1)
    [string] $TaskName = 'AIProxy Killswitch Watchdog'
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$logs = Join-Path $here 'logs'
Start-Transcript -Path (Join-Path $logs ("harden-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))) | Out-Null
function Write-Step($t) { Write-Host "`n== $t" -ForegroundColor Cyan }
function Invoke-Icacls([string[]]$a) {
    $o = & icacls.exe @a 2>&1
    if ($LASTEXITCODE -ne 0) { throw "icacls $($a -join ' ') -> код $LASTEXITCODE`n$o" }
}
try {
    $acct = "$env:COMPUTERNAME\$UserName"
    $sid  = (New-Object Security.Principal.NTAccount($acct)).Translate([Security.Principal.SecurityIdentifier]).Value
    Write-Host "Пользователь $acct  SID $sid"
    $admins = (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object { $_.SID.Value -eq $sid })
    if ($admins) { throw "$acct состоит в Администраторах - остановка." }

    # ------------------------------------------------------------ 1. ACL папки скриптов
    if ($SkipFolderAcl) { Write-Step "Права на папку: ПРОПУЩЕНО (-SkipFolderAcl). aiproxy по-прежнему может менять скрипты киллсвитча." } else {
    Write-Step "Папка ${here}: только чтение для $UserName (logs - запись)"
    # Группы, в которые входит aiproxy: им тоже нельзя оставлять запись
    # (у папок в корне C:\ по умолчанию «Прошедшие проверку» имеют Изменение).
    $broad = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-4', 'S-1-2-0', 'S-1-5-113')
    $me    = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    Invoke-Icacls @($here, '/inheritance:d', '/Q')                         # унаследованные ACE -> явные
    foreach ($s in @($sid) + $broad) { Invoke-Icacls @($here, '/remove:g', "*$s", '/Q') }
    Invoke-Icacls @($here, '/grant:r', "*$me`:(OI)(CI)F", '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F',
                           '*S-1-5-11:(OI)(CI)RX', "*$sid`:(OI)(CI)RX", '/Q')
    Invoke-Icacls @($here, '/setowner', '*S-1-5-32-544', '/Q')
    Get-ChildItem -LiteralPath $here -Force | Where-Object { $_.Name -ne 'logs' } | ForEach-Object {
        Invoke-Icacls @($_.FullName, '/reset', '/T', '/C', '/Q')           # дети наследуют только новые права
        Invoke-Icacls @($_.FullName, '/setowner', '*S-1-5-32-544', '/T', '/C', '/Q')  # владелец мог бы сменить права
    }
    Invoke-Icacls @($logs, '/reset', '/T', '/C', '/Q')
    Invoke-Icacls @($logs, '/grant', "*$sid`:(OI)(CI)M", '/Q')
    & icacls.exe $here | Out-String | Write-Host
    # Проверка: ни aiproxy, ни его группы не имеют записи/удаления/смены прав на скрипты.
    $mask = 0x2 -bor 0x4 -bor 0x10000 -bor 0x40000 -bor 0x80000   # WriteData, AppendData, Delete, WRITE_DAC, WRITE_OWNER
    foreach ($f in 'check-firewall.ps1', 'setup-aiproxy.ps1', 'harden-aiproxy.ps1', 'watchdog-aiproxy.ps1', '') {
        $path  = if ($f) { Join-Path $here $f } else { $here }
        $rules = (Get-Acl -LiteralPath $path).GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
        $bad = @($rules | Where-Object { $_.AccessControlType -eq 'Allow' -and (@($sid) + $broad) -contains $_.IdentityReference.Value -and
                                         (([long]$_.FileSystemRights) -band $mask) })
        if ($bad) { throw "Осталась запись на '$f' у: $(($bad | ForEach-Object { "$($_.IdentityReference)=$($_.FileSystemRights)" }) -join '; ')" }
    }
    Write-Host "OK: $UserName и его группы могут только читать скрипты; запись - только в logs\"
    }

    # Остановить уже работающего сторожа: иначе он продолжит работать со старой копией скрипта
    # и может держать открытым AIProxyUserGuard.exe во время копирования.
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
    }
    $gd = Join-Path $env:ProgramFiles 'AIProxy User Guard'
    $gx = Join-Path $gd 'AIProxyUserGuard.exe'

    # ------------------------------------------------------------ 2. UserGuard (если передан -UserGuardBinary)
    if ($UserGuardBinary) {
        Write-Step 'AIProxyUserGuard (WFP-фильтры по SID aiproxy и по cowork-svc.exe)'
        $srcHash = (Get-FileHash -LiteralPath $UserGuardBinary -Algorithm SHA256).Hash
        Write-Host "SHA256 исходного файла: $srcHash  (сверьте с выводом build-user-guard.cmd)"
        if (-not (Test-Path $gd)) { New-Item -ItemType Directory -Path $gd | Out-Null }
        Copy-Item -LiteralPath $UserGuardBinary -Destination $gx -Force
        if ((Get-FileHash $gx -Algorithm SHA256).Hash -ne $srcHash) { throw 'Копия отличается от исходного файла.' }
        & $gx install $UserName; if ($LASTEXITCODE -ne 0) { throw "UserGuard install: код $LASTEXITCODE" }
        & $gx check   $UserName; if ($LASTEXITCODE -ne 0) { throw "UserGuard check: код $LASTEXITCODE" }
        Write-Host 'Откат: & "C:\Program Files\AIProxy User Guard\AIProxyUserGuard.exe" remove aiproxy'
    }

    # ------------------------------------------------------------ 2b. Cowork (cowork-svc.exe, LocalSystem)
    . (Join-Path $here 'guard-state.ps1')
    $cx = Get-CoworkExe
    if ($cx -and (Test-Path -LiteralPath $gx)) {
        Write-Step 'Cowork: WFP-фильтр для cowork-svc.exe (всё, кроме loopback, запрещено)'
        Write-Host "Служба CoworkVMService: $cx"
        Stop-Service -Name CoworkVMService -Force -ErrorAction SilentlyContinue   # могла работать без фильтра
        & $gx cowork-install $cx
        & $gx cowork-check   $cx
        if ($LASTEXITCODE -ne 0) {
            Write-Host "ВНИМАНИЕ: фильтр Cowork не подтверждён (код $LASTEXITCODE). Сторож будет гасить CoworkVMService, пока он не встанет." -ForegroundColor Red
        }
        Write-Host 'Откат: & "C:\Program Files\AIProxy User Guard\AIProxyUserGuard.exe" cowork-remove'
        Write-Host 'Прокси для Cowork берётся из настроек Windows пользователя, запустившего Claude (у aiproxy: 127.0.0.1:2080 из aiproxy-user-config.ps1).'
    } elseif ($cx) {
        Write-Host "ВНИМАНИЕ: служба CoworkVMService есть, но $gx не установлен - Cowork НЕ защищён (передайте -UserGuardBinary)." -ForegroundColor Red
    }

    # ------------------------------------------------------------ 3. сторож
    Write-Step 'Сторож (SYSTEM)'
    $wd = Join-Path $env:ProgramData 'AIProxyKillswitch'
    if (-not (Test-Path $wd)) { New-Item -ItemType Directory -Path $wd | Out-Null }
    if ((Get-Item $wd).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "$wd - точка повторной обработки, остановка." }
    Invoke-Icacls @($wd, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-32-545:(OI)(CI)RX', '/Q')
    Copy-Item (Join-Path $here 'guard-state.ps1') (Join-Path $wd 'guard-state.ps1') -Force
    Copy-Item (Join-Path $here 'check-firewall.ps1')   (Join-Path $wd 'check-firewall.ps1')   -Force
    Copy-Item (Join-Path $here 'watchdog-aiproxy.ps1') (Join-Path $wd 'watchdog-aiproxy.ps1') -Force
    Get-ChildItem $wd -File | ForEach-Object { Invoke-Icacls @($_.FullName, '/reset', '/Q') }

    $ps  = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $act = New-ScheduledTaskAction -Execute $ps -Argument ("-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File `"{0}`" -UserName {1}" -f (Join-Path $wd 'watchdog-aiproxy.ps1'), $UserName)
    $trg = New-ScheduledTaskTrigger -AtStartup
    $pri = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
              -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName $TaskName -Action $act -Trigger $trg -Principal $pri -Settings $set `
        -Description 'Завершает процессы aiproxy и гасит Cowork, если киллсвитч перестал применяться' -Force | Out-Null
    $startedAt = [datetime]::UtcNow
    Start-ScheduledTask -TaskName $TaskName
    $deadline = $startedAt.AddSeconds(35)
    do {
        Start-Sleep -Seconds 2
        $ready = (Get-Item (Join-Path $wd 'status.txt') -ErrorAction SilentlyContinue).LastWriteTimeUtc -ge $startedAt
        if ($cx) {
            $freshCowork = (Get-Item (Join-Path $wd 'cowork-status.txt') -ErrorAction SilentlyContinue).LastWriteTimeUtc -ge $startedAt
            $ready = $ready -and $freshCowork
        }
    } until ($ready -or [datetime]::UtcNow -gt $deadline)
    if (!$ready) { throw 'Нет новых статусов после запуска сторожа.' }
    Get-ScheduledTask -TaskName $TaskName | Format-Table TaskName, State -AutoSize | Out-String | Write-Host
    if (Test-Path (Join-Path $wd 'watchdog.log')) { Get-Content (Join-Path $wd 'watchdog.log') -Tail 4 | Write-Host }

    if ((Get-ScheduledTask -TaskName $TaskName).State -ne 'Running') { throw 'Сторож не запущен.' }
    Assert-RecentState (Get-Content (Join-Path $wd 'status.txt') -Raw -Encoding UTF8) $sid
    if ($cx) { Assert-CoworkReady } else { Write-Warning 'Нет CoworkVMService. Запуск Claude пока закрыт.' }
    Write-Step 'ГОТОВО'
} catch {
    Write-Host "ОШИБКА: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
} finally {
    try { Stop-Transcript | Out-Null } catch {}
}
