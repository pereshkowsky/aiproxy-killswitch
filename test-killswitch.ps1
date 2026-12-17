# Запускать в Windows PowerShell 5.1 от локального aiproxy.
# 0 = подтверждено для указанного режима, 1 = утечка/неожиданный IP, 2 = нет подтверждения.
param(
    [string]$Mode,
    [string]$ExpectedIP,
    [switch]$UserOnly
)
$ErrorActionPreference = 'Stop'
$exitCode = 2
$logging = $false
try {
    . (Join-Path $PSScriptRoot 'guard-state.ps1')
    Assert-ProxyIdentity
    if (!$Mode) { $Mode = Read-Host 'Режим (ProxyOn или ProxyOff)' }
    if ($Mode -notin 'ProxyOn','ProxyOff') { throw 'Неизвестный режим.' }
    if ($Mode -eq 'ProxyOn') {
        if (!$ExpectedIP) { $ExpectedIP = Read-Host 'Ожидаемый внешний IPv4 прокси' }
        Assert-ExpectedIPv4 $ExpectedIP
    }
    $log = Join-Path $PSScriptRoot ("logs\test-{0:yyyyMMdd-HHmmss-fff}.log" -f (Get-Date))
    Start-Transcript -LiteralPath $log | Out-Null
    $logging = $true
    Write-Host "[0] Режим $Mode"
    $gate = @()
    if (!$UserOnly) { $gate += '-RequireCowork' }
    else { Write-Warning 'Только aiproxy. Cowork не проверяется. Этого недостаточно для запуска Claude.' }
    & "$PSHOME\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\check-firewall.ps1" @gate
    if ($LASTEXITCODE -ne 0) { throw 'Защита не подтверждена. Сетевые пробы отменены.' }

    . (Join-Path $PSScriptRoot 'network-probes.ps1')
    $uncertain = $null
    try { Test-DirectNetwork }
    catch {
        if ($_.Exception.Message -like 'LEAK:*') { throw }
        $uncertain = $_.Exception.Message
        Write-Warning $uncertain
    }
    Test-ProxyNetwork $Mode $ExpectedIP
    if ($uncertain) { throw $uncertain }
    Write-Host '[5] Процессы (дополнительно проверьте whoami внутри Code):'
    foreach ($img in 'claude.exe','Antigravity.exe','language_server.exe') {
        $rows = tasklist.exe /v /fo csv /nh /fi "imagename eq $img" |
            Where-Object { $_ -like '"*' } | ConvertFrom-Csv -Header Image,PID,Session,Num,Mem,Status,User,CPU,Title
        foreach ($row in $rows) { Write-Host "$($row.Image) pid=$($row.PID) user=$($row.User)" }
    }
    if (!$UserOnly) { Assert-CoworkReady }
    Write-Host "PASS $Mode (UserOnly=$UserOnly). Сеть задачи Cowork проверяется отдельно." -ForegroundColor Green
    $exitCode = 0
} catch {
    if ($_.Exception.Message -like 'LEAK:*') { $exitCode = 1 }
    Write-Host "STOP ($exitCode) $($_.Exception.Message)" -ForegroundColor Red
} finally {
    if ($logging) { Stop-Transcript | Out-Null }
}
exit $exitCode
