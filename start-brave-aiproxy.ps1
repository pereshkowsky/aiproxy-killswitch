$ErrorActionPreference = 'Stop'
try {
    $account = [Security.Principal.WindowsIdentity]::GetCurrent()
    $expected = ([Security.Principal.NTAccount]::new($env:COMPUTERNAME, 'aiproxy')).Translate([Security.Principal.SecurityIdentifier])
    if ($account.User.Value -ne $expected.Value) { throw 'Запустите ярлык Brave (aiproxy) с рабочего стола.' }
    $check = Join-Path $PSScriptRoot 'check-firewall.ps1'
    & "$PSHOME\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File $check -CheckIdentity
    if ($LASTEXITCODE -ne 0) { throw 'Проверка киллсвитча не прошла.' }
    $exe = Join-Path $env:ProgramFiles 'BraveSoftware\Brave-Browser\Application\brave.exe'
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Brave не найден.' }
    $profileDir = Join-Path $env:LOCALAPPDATA 'AIProxyBrave'
    $homePage = [uri]::new((Join-Path $PSScriptRoot 'brave-proxy-check.html')).AbsoluteUri
    $argsText = '--user-data-dir="{0}" --proxy-server=http://127.0.0.1:2080 --no-first-run --no-default-browser-check --new-window "{1}"' -f $profileDir,$homePage
    Start-Process -FilePath $exe -ArgumentList $argsText -WindowStyle Normal -ErrorAction Stop
} catch {
    (New-Object -ComObject WScript.Shell).Popup($_.Exception.Message, 30, 'Brave (aiproxy)', 16) | Out-Null
    exit 1
}
