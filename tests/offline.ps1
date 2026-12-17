# Windows PowerShell 5.1. Без установки, UAC, внешних запросов и правки реестра.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$script:count = 0
function Confirm-Case([string]$Label, [scriptblock]$Run, [string]$Reject = '') {
    $caught = $null
    try { & $Run | Out-Null } catch { $caught = $_ }
    if ($Reject) {
        if (!$caught -or $caught.Exception.Message -notmatch $Reject) { throw "$Label — ожидался отказ $Reject, получено $caught" }
    } elseif ($caught) { throw $caught }
    $script:count++
}
$files = @(Get-ChildItem -LiteralPath $root,"$root\tests","$root\native" -File)
foreach ($file in $files) {
    if ($file.Extension -eq '.ps1') {
        $raw = [IO.File]::ReadAllBytes($file.FullName)
        if (($raw[0..2] -join ',') -ne '239,187,191') { throw "Нет UTF-8 BOM: $file" }
        $tokens = $null
        $errors = $null
        $tree = [Management.Automation.Language.Parser]::ParseFile($file.FullName,[ref]$tokens,[ref]$errors)
        if ($errors.Count) { throw "$file $errors" }
        foreach ($fn in $tree.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst]},$true)) {
            if (Get-Alias -Name $fn.Name -ErrorAction SilentlyContinue) { throw "Имя совпадает с alias: $($fn.Name)" }
        }
    }
    if ($file.Extension -eq '.cmd') {
        $body = [IO.File]::ReadAllText($file.FullName)
        if ($body -match '(?<!\r)\n') { throw "Нужен CRLF: $file" }
        if ($file.DirectoryName -eq $root -and $body -notmatch '(?s)check-firewall\.ps1.*if errorlevel 1.*runas\.exe') { throw "Нет проверки: $file" }
    }
}
. "$root\guard-state.ps1"
. "$root\network-probes.ps1"
. "$root\folder-rights.ps1"
$now = [datetime]::UtcNow
$exe = 'C:\Program Files\Claude\cowork-svc.exe'
$stamp = $now.ToString('o')
Confirm-Case 'quoted path' { if ((ConvertTo-CoworkPath ('"' + $exe + '" -s')) -ne $exe) { throw 'path' } }
Confirm-Case 'unquoted path' { if ((ConvertTo-CoworkPath "$exe -s") -ne $exe) { throw 'path' } }
Confirm-Case 'wrong executable' { ConvertTo-CoworkPath 'C:\not-cowork-svc.exe' } 'ImagePath'
Confirm-Case 'fresh' { Assert-RecentState "OK $stamp $exe" $exe $now }
Confirm-Case 'missing service' { Assert-RecentState "OK $stamp no-service" 'no-service' $now } 'сторож'
Confirm-Case 'legacy' { Assert-RecentState "OK $stamp" 'account' $now } 'сторож'
Confirm-Case 'wrong account' { Assert-RecentState "OK $stamp old" 'new' $now } 'сторож'
Confirm-Case 'new version' { Assert-RecentState "OK $stamp $exe" "C:\v2\cowork-svc.exe" $now } 'сторож'
Confirm-Case 'failed' { Assert-RecentState "FAIL $stamp $exe" $exe $now } 'сторож'
Confirm-Case 'future' { Assert-RecentState "OK $stamp $exe" $exe $now.AddSeconds(-1) } 'время'
Confirm-Case 'expired' { Assert-RecentState "OK $stamp $exe" $exe $now.AddSeconds(21) } 'устарел'
Confirm-Case 'absent' { function Get-CoworkExe { return $null }; Assert-CoworkReady } 'отсутствует'
Confirm-Case 'IPv4' { Assert-ExpectedIPv4 '1.1.1.1' }
foreach ($invalid in '','127.0.0.1','0.0.0.0','1.1','bad-ip') {
    Confirm-Case 'bad expected' { Assert-ExpectedIPv4 $invalid } 'IPv4'
}
Confirm-Case 'denied' { Assert-SocketDenial ([Net.Sockets.SocketException]::new(10013)) }
Confirm-Case 'timeout' { Assert-SocketDenial ([Net.Sockets.SocketException]::new(10060)) } 'не доказана'
Confirm-Case 'no route' { Assert-SocketDenial ([Net.Sockets.SocketException]::new(10051)) } 'не доказана'
Confirm-Case 'protect root' { Assert-ProjectPath $root $root } 'Защищённый'
Confirm-Case 'protect child' { Assert-ProjectPath "$root\native" $root } 'Защищённый'
Confirm-Case 'protect parent' { Assert-ProjectPath (Split-Path $root) $root } 'родител'
Confirm-Case 'allow sibling' { Assert-ProjectPath "$root\native" "$root\tests" }
# Подмены действуют только внутри дочерней области видимости PowerShell.
& {
    $saved = @{}
    foreach ($key in 'HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY') { $saved[$key] = [Environment]::GetEnvironmentVariable($key) }
    try {
        $env:HTTP_PROXY = $env:HTTPS_PROXY = $env:ALL_PROXY = 'http://127.0.0.1:2080'
        $env:NO_PROXY = 'localhost,127.0.0.1,::1'
        function Test-ProxyListener([string]$Mode) { if (!$Mode) { throw 'mode' } }
        function Invoke-AddressProbe([string[]]$Options) {
            if ($Options -contains '--noproxy') { return $direct }
            if ($Options -contains '--proxy') { return $explicit }
            return $auto
        }
        $good = @{ Code=0; Body='1.1.1.1' }
        $bad = @{ Code=0; Body='8.8.8.8' }
        $off = @{ Code=7; Body='' }
        $auto = $explicit = $good
        $direct = $off
        Confirm-Case 'online' { Test-ProxyNetwork ProxyOn '1.1.1.1' }
        $direct = $good
        Confirm-Case 'direct leak' { Test-ProxyNetwork ProxyOn '1.1.1.1' } '^LEAK:'
        $direct = $off
        $explicit = $bad
        Confirm-Case 'explicit mismatch' { Test-ProxyNetwork ProxyOn '1.1.1.1' } '^LEAK:'
        $explicit = $good
        $auto = $bad
        Confirm-Case 'auto mismatch' { Test-ProxyNetwork ProxyOn '1.1.1.1' } '^LEAK:'
        $auto = $off
        Confirm-Case 'missing environment proxy' { Test-ProxyNetwork ProxyOn '1.1.1.1' } 'curl 7'
        Confirm-Case 'explicit offline leak' { Test-ProxyNetwork ProxyOff } '^LEAK:'
        $explicit = $off
        Confirm-Case 'missing explicit proxy' { Test-ProxyNetwork ProxyOn '1.1.1.1' } 'curl 7'
        Confirm-Case 'offline' { Test-ProxyNetwork ProxyOff }
        $auto = $good
        Confirm-Case 'auto offline leak' { Test-ProxyNetwork ProxyOff } '^LEAK:'
        $auto = @{ Code=35; Body='' }
        Confirm-Case 'TLS is not blocked' { Test-ProxyNetwork ProxyOff } 'curl 35'
    } finally {
        foreach ($key in $saved.Keys) { [Environment]::SetEnvironmentVariable($key,$saved[$key],'Process') }
    }
}
Confirm-Case 'Claude gate before runas' {
    $cmd = [IO.File]::ReadAllText("$root\Claude (aiproxy).cmd")
    if ($cmd -notmatch '(?s)-RequireCowork.*runas\.exe.*start-app\.ps1 -App Claude') { throw 'guard missing' }
}
Confirm-Case 'watchdog rejects no-service' {
    $wd = [IO.File]::ReadAllText("$root\watchdog-aiproxy.ps1")
    if (!$wd.Contains("Set-StateFile 'cowork-status.txt' `$false 'no-service'")) { throw 'bad status' }
}
Confirm-Case 'deployed dependencies' {
    $harden = [IO.File]::ReadAllText("$root\harden-aiproxy.ps1")
    foreach ($dep in 'watchdog-aiproxy.ps1','check-firewall.ps1','guard-state.ps1') {
        if (!($harden -replace ' +',' ').Contains("Copy-Item (Join-Path `$here '$dep') (Join-Path `$wd '$dep')")) { throw "missing $dep" }
    }
}
Write-Host "PASS: $script:count offline cases, PowerShell parser, aliases, BOM and CMD guards."
