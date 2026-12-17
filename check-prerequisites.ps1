# Только чтение. Никаких внешних запросов и запуска приложений.
param([switch]$SkipClaude, [switch]$SkipBuild)
$ErrorActionPreference = 'Stop'
$failed = [Collections.Generic.List[string]]::new()
function Show-Requirement([string]$Label, [bool]$Ready, [switch]$Optional) {
    if ($Ready) { Write-Host "OK    $Label" }
    elseif ($Optional) { Write-Host "INFO  $Label (дополнительно)" }
    else { Write-Host "STOP  $Label"; $failed.Add($Label) }
}
Show-Requirement 'Windows PowerShell 5.1 x64' ($PSVersionTable.PSVersion.Major -eq 5 -and [Environment]::Is64BitProcess)
Show-Requirement 'Windows 11 x64' ([Environment]::OSVersion.Version.Build -ge 22000 -and $env:PROCESSOR_ARCHITECTURE -eq 'AMD64')
Show-Requirement 'C:\AI-Tools\ai-proxy' ($PSScriptRoot -eq 'C:\AI-Tools\ai-proxy')
foreach ($service in 'BFE','MpsSvc','Schedule','seclogon') {
    $s = Get-Service -Name $service -ErrorAction SilentlyContinue
    Show-Requirement $service ($null -ne $s -and $s.StartType -ne 'Disabled')
}
foreach ($cmd in 'runas.exe','curl.exe','Get-LocalUser','Get-NetFirewallRule','Get-ScheduledTask') {
    Show-Requirement $cmd ($null -ne (Get-Command $cmd -ErrorAction SilentlyContinue))
}
if (!$SkipBuild) {
    Show-Requirement 'VS 2022 Build Tools C++ x64' (Test-Path 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat')
}
if (!$SkipClaude) {
    $pkg = Get-AppxPackage -Name Claude | Where-Object PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc'
    Show-Requirement 'Claude MSIX в текущем профиле' ($null -ne $pkg)
    Show-Requirement 'CoworkVMService' (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\CoworkVMService')
}
Show-Requirement 'TCP LISTEN 127.0.0.1:2080 (проверьте владельца)' ([bool]([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners() |
    Where-Object { $_.Port -eq 2080 -and $_.Address.ToString() -eq '127.0.0.1' }))
foreach ($cmd in 'node.exe','python.exe','git.exe') {
    Show-Requirement $cmd ($null -ne (Get-Command $cmd -ErrorAction SilentlyContinue)) -Optional
}
foreach ($file in 'BraveSoftware\Brave-Browser\Application\brave.exe','Notepad++\notepad++.exe') {
    Show-Requirement $file (Test-Path (Join-Path $env:ProgramFiles $file)) -Optional
}
if ($failed.Count) { exit 2 }
Write-Host 'Предварительные условия проверены. Сеть и фильтры не тестировались.'
exit 0
