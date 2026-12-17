# Запуск от владельца профиля. Только чтение выбранных папок и просмотр корня без наследования.
[CmdletBinding(SupportsShouldProcess)]
param([Parameter(Mandatory)][ValidateSet('Desktop','Documents','Downloads','Pictures','Music','Videos')][string[]]$Folders)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\folder-rights.ps1"
$account = [Security.Principal.NTAccount]::new([Environment]::MachineName,'aiproxy')
$sid = $account.Translate([Security.Principal.SecurityIdentifier]).Value
if ($sid -eq [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) { throw 'Запустите из основного профиля.' }
$paths = foreach ($folder in $Folders) {
    $dir = Join-Path $env:USERPROFILE $folder
    Assert-ProjectPath $dir $PSScriptRoot
    Assert-ProjectPath $dir 'C:\AI-Tools\ai-proxy'
    $dir
}
if ($PSCmdlet.ShouldProcess($env:USERPROFILE,'aiproxy RX только на корень профиля')) {
    & "$env:SystemRoot\System32\icacls.exe" $env:USERPROFILE /grant "*$sid`:RX" /Q | Out-Null
    if ($LASTEXITCODE) { throw 'Не удалось дать доступ к корню профиля.' }
}
foreach ($dir in $paths) {
    if ($PSCmdlet.ShouldProcess($dir,'aiproxy R с наследованием')) { Grant-ProxyFolder $dir $sid 'R' }
}
