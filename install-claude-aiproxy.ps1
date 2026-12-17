<#
  Запускать ОТ ИМЕНИ aiproxy ('Установить Claude (aiproxy).cmd').
  Claude у основного пользователя стоит как MSIX-пакет (Claude_pzs8sxrjxfjjc).
  Файлы пакета уже лежат в C:\Program Files\WindowsApps, поэтому ничего не скачивается:
  пакет просто регистрируется для aiproxy. После обновления повторите проверки.
#>
$ErrorActionPreference = 'Stop'
$family = 'Claude_pzs8sxrjxfjjc'
$logDir = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'logs'
try { Start-Transcript -Path (Join-Path $logDir ("install-claude-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))) | Out-Null } catch {}

try {
    Write-Host "Пользователь: $env:USERDOMAIN\$env:USERNAME"
    . (Join-Path $PSScriptRoot 'guard-state.ps1')
    Assert-ProxyIdentity
    & "$PSHOME\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\check-firewall.ps1"
    if ($LASTEXITCODE -ne 0) { throw 'Защита не подтверждена.' }

    $pkg = Get-AppxPackage -Name 'Claude' | Where-Object { $_.PackageFamilyName -eq $family }
    if ($pkg) {
        Write-Host "Уже зарегистрирован: $($pkg.PackageFullName)"
    } else {
        try {
            Add-AppxPackage -RegisterByFamilyName -MainPackage $family
        } catch {
            Write-Warning "RegisterByFamilyName не сработал: $($_.Exception.Message). Пробую через манифест."
            $dir = Get-ChildItem 'C:\Program Files\WindowsApps' -Directory -Filter "Claude_*_x64__pzs8sxrjxfjjc" -ErrorAction Stop |
                   Sort-Object { [version]($_.Name.Split('_')[1]) } -Descending | Select-Object -First 1
            if (-not $dir) { throw 'Не нашёл папку пакета Claude в WindowsApps.' }
            Add-AppxPackage -Register (Join-Path $dir.FullName 'AppxManifest.xml') -DisableDevelopmentMode
        }
        $pkg = Get-AppxPackage -Name 'Claude' | Where-Object { $_.PackageFamilyName -eq $family }
        if (-not $pkg) { throw 'Пакет так и не зарегистрировался.' }
        Write-Host "Зарегистрирован: $($pkg.PackageFullName)"
    }

    $alias = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\claude-desktop.exe'
    if (Test-Path $alias) { Write-Host "Алиас запуска есть: $alias" -ForegroundColor Green }
    else { throw "Алиаса $alias нет - ярлык 'Claude (aiproxy).cmd' не сработает, нужен другой способ запуска." }
    Write-Host 'OK'
}
catch {
    Write-Host "ОШИБКА: $($_.Exception.Message)" -ForegroundColor Red
    exit 1
}
finally {
    try { Stop-Transcript | Out-Null } catch {}
}
