<#
  Сторож киллсвитча. Работает ОТ SYSTEM из защищённой папки C:\ProgramData\AIProxyKillswitch
  (туда его копирует harden-aiproxy.ps1; aiproxy не может её изменить).

  1. aiproxy - каждые IntervalSec секунд check-firewall.ps1 (правило Windows Firewall применяется ИЛИ
     фильтры AIProxyUserGuard на месте). Нет защиты -> taskkill /F /T всех процессов aiproxy, повторно,
     пока защита не вернётся. Вердикт пишется в status.txt (его читает check-firewall от не-админа).

  2. Cowork - каждые CoworkTickSec секунд путь службы CoworkVMService (cowork-svc.exe, LocalSystem;
     путь содержит версию Claude и меняется при каждом обновлении) сверяется с WFP-фильтром
     «AIProxy cowork killswitch». Путь новый или фильтр не прошёл проверку -> служба останавливается,
     cowork-svc.exe убивается, фильтр переустанавливается под текущий путь (cowork-install) и
     проверяется заново. Пока проверка не прошла, служба гасится на каждом такте (fail-closed).
     Раз в CoworkRecheckSec секунд полная проверка фильтра повторяется даже без смены пути.
     Состояние пишется в cowork-status.txt.

  Лог: C:\ProgramData\AIProxyKillswitch\watchdog.log (только смены состояния и действия).
#>
param(
    [ValidateSet('aiproxy')][string] $UserName = 'aiproxy',
    [int]    $IntervalSec = 10,
    [int]    $CoworkTickSec = 2,
    [ValidateRange(1,10)][int] $CoworkRecheckSec = 10,
    [string] $GuardExe = (Join-Path $env:ProgramFiles 'AIProxy User Guard\AIProxyUserGuard.exe')
)
$ErrorActionPreference = 'Continue'
$dir   = Split-Path -Parent $MyInvocation.MyCommand.Path
$check = Join-Path $dir 'check-firewall.ps1'
$log   = Join-Path $dir 'watchdog.log'
$who   = "$env:COMPUTERNAME\$UserName"
$CoworkService = 'CoworkVMService'
. (Join-Path $dir 'guard-state.ps1')
$account = [Security.Principal.NTAccount]::new([Environment]::MachineName, $UserName)
$sid = $account.Translate([Security.Principal.SecurityIdentifier]).Value

function Write-WatchLog([string]$m) {
    $line = '{0:yyyy-MM-dd HH:mm:ss}  {1}' -f (Get-Date), $m
    try {
        if ((Test-Path $log) -and (Get-Item $log).Length -gt 5MB) { Move-Item $log "$log.old" -Force }
        Add-Content -Path $log -Value $line -Encoding UTF8
    } catch { Write-Warning $_.Exception.Message }
}
function Set-StateFile([string]$name, [bool]$ok, [string]$extra = '') {
    try {
        $state = if ($ok) { 'OK' } else { 'FAIL' }
        [IO.File]::WriteAllText((Join-Path $dir $name), ("{0} {1:o} {2}" -f $state, (Get-Date).ToUniversalTime(), $extra).Trim())
    } catch { Write-Warning $_.Exception.Message }
}
function Stop-Cowork([string]$why) {
    Stop-Service -Name $CoworkService -Force -ErrorAction SilentlyContinue
    $out = (& taskkill.exe /F /IM cowork-svc.exe 2>&1 | Out-String).Trim()
    if ($out -and $out -notmatch 'не найден|not found') { Write-WatchLog "Cowork: $why; taskkill: $($out -replace '\s+', ' ')" }
}
function Invoke-Guard([string[]]$a) {
    if (-not (Test-Path -LiteralPath $GuardExe)) { return @{ ok = $false; out = "нет $GuardExe" } }
    $global:LASTEXITCODE = -1
    $o = (& $GuardExe @a 2>&1 | Out-String).Trim() -replace '\s+', ' '
    return @{ ok = ($LASTEXITCODE -eq 0); out = $o }
}

Write-WatchLog "старт: пользователь $who, интервал $IntervalSec с; Cowork: служба $CoworkService, такт $CoworkTickSec с"
$last = $null              # последний вердикт по aiproxy
$nextMain = Get-Date       # когда снова проверять aiproxy
$coworkOkExe = $null       # путь, для которого фильтр Cowork подтверждён
$coworkOkAt = [datetime]::MinValue
$coworkLast = $null        # последний вердикт по Cowork (для лога)

while ($true) {
    # ---------------------------------------------------------------- 1. aiproxy
    if ((Get-Date) -ge $nextMain) {
        $nextMain = (Get-Date).AddSeconds($IntervalSec)
        $ok = $false
        $detail = ''
        try {
            $global:LASTEXITCODE = -1
            $detail = (& $check -UserName $UserName -NoStatusFile *>&1 | Out-String).Trim()
            $ok = ($LASTEXITCODE -eq 0)
        } catch { $detail = "исключение: $($_.Exception.Message)" }
        if ($ok -ne $last) { Write-WatchLog ($(if ($ok) { 'OK: ' } else { 'ЗАЩИТЫ НЕТ: ' }) + ($detail -replace '\s+', ' ')) }
        $last = $ok
        # Папку может менять только SYSTEM/Администраторы, поэтому подделать файл процесс aiproxy не может.
        Set-StateFile 'status.txt' $ok $sid
        if (-not $ok) {
            $out = (& taskkill.exe /F /T /FI "USERNAME eq $who" 2>&1 | Out-String).Trim()
            if ($out -and $out -notmatch 'отсутствуют|не найдены|No tasks') { Write-WatchLog "taskkill: $($out -replace '\s+', ' ')" }
        }
    }

    # ---------------------------------------------------------------- 2. Cowork
    try {
        $exe = Get-CoworkExe
        if (-not $exe) {
            if ($coworkLast -ne 'absent') { Write-WatchLog "Cowork: служба $CoworkService не найдена - нечего защищать" }
            $coworkLast = 'absent'
            $coworkOkExe = $null
            Set-StateFile 'cowork-status.txt' $false 'no-service'
        } elseif ($exe -ne $coworkOkExe -or ((Get-Date) - $coworkOkAt).TotalSeconds -ge $CoworkRecheckSec) {
            if ($coworkOkExe -ne $exe) { Set-StateFile 'cowork-status.txt' $false 'pending' }
            $r = Invoke-Guard @('cowork-check', $exe)
            if (-not $r.ok) {
                $why = if ($coworkOkExe -and $exe -ne $coworkOkExe) { "путь сменился ($exe)" } else { "фильтр не подтверждён: $($r.out)" }
                Set-StateFile 'cowork-status.txt' $false 'checking'
                Stop-Cowork $why
                $i = Invoke-Guard @('cowork-install', $exe)
                $r = Invoke-Guard @('cowork-check', $exe)
                Write-WatchLog "Cowork: $why -> cowork-install: $($i.out) | cowork-check: $($r.out)"
            }
            if ($r.ok) {
                if ($coworkLast -ne 'ok' -or $exe -ne $coworkOkExe) { Write-WatchLog "Cowork OK: фильтр для $exe" }
                $coworkOkExe = $exe
                $coworkOkAt = Get-Date
                $coworkLast = 'ok'
                Set-StateFile 'cowork-status.txt' $true $exe
            } else {
                if ($coworkLast -ne 'fail') { Write-WatchLog "Cowork ЗАЩИТЫ НЕТ: служба будет гаситься, пока фильтр не встанет" }
                $coworkLast = 'fail'
                $coworkOkExe = $null
                Stop-Cowork 'фильтр не установлен'
                Set-StateFile 'cowork-status.txt' $false $exe
            }
        }
    } catch {
        Write-WatchLog "Cowork: исключение $($_.Exception.Message) - гашу службу"
        $coworkOkExe = $null
        Set-StateFile 'cowork-status.txt' $false 'error'
        Stop-Cowork 'исключение'
    }
    Start-Sleep -Seconds $CoworkTickSec
}
