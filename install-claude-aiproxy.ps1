<#
  Запускать ОТ ИМЕНИ aiproxy ('Установить Claude (aiproxy).cmd').
  Claude у основного пользователя стоит как MSIX-пакет (Claude_pzs8sxrjxfjjc).
  Файлы пакета уже лежат в C:\Program Files\WindowsApps, поэтому ничего не скачивается:
  пакет просто регистрируется для aiproxy. Обновления Claude потом ставит сам (через прокси).
#>
$ErrorActionPreference = 'Stop'
$family = 'Claude_pzs8sxrjxfjjc'
$logDir = Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'logs'
try { Start-Transcript -Path (Join-Path $logDir ("install-claude-{0:yyyyMMdd-HHmmss}.log" -f (Get-Date))) | Out-Null } catch {}

try {
    Write-Host "Пользователь: $env:USERDOMAIN\$env:USERNAME"
    if ($env:USERNAME -ne 'aiproxy') { throw 'Это нужно запускать от aiproxy, а не от основного пользователя.' }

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
    else { Write-Warning "Алиаса $alias нет - ярлык 'Claude (aiproxy).cmd' не сработает, нужен другой способ запуска." }
    Write-Host 'OK'
}
catch {
    Write-Host "ОШИБКА: $($_.Exception.Message)" -ForegroundColor Red
}
finally {
    try { Stop-Transcript | Out-Null } catch {}
}
