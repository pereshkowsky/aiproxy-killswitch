param([Parameter(Mandatory)][ValidateSet('Claude','Antigravity')][string]$App)
$ErrorActionPreference = 'Stop'
try {
    $flags = @('-CheckIdentity')
    if ($App -eq 'Claude') {
        $flags += '-RequireCowork'
        $path = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\claude-desktop.exe'
    } else {
        $path = Join-Path $env:LOCALAPPDATA 'Programs\Antigravity\Antigravity.exe'
    }
    & "$PSHOME\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "$PSScriptRoot\check-firewall.ps1" @flags
    if ($LASTEXITCODE -ne 0) { throw 'Защита не подтверждена. Проверьте сторожа и фильтры.' }
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) { throw "Не найден $path" }
    Start-Process -FilePath $path -ArgumentList '--proxy-server=http://127.0.0.1:2080' -WorkingDirectory $env:USERPROFILE
} catch {
    (New-Object -ComObject WScript.Shell).Popup($_.Exception.Message, 30, 'aiproxy', 16) | Out-Null
    exit 1
}
