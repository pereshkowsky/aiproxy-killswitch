# Основной пользователь. Ярлыки всегда ведут на защищённые .cmd.
[CmdletBinding(SupportsShouldProcess)]
param([switch]$IncludeAntigravity, [switch]$IncludeBrave, [string]$ClaudeIcon)
$ErrorActionPreference = 'Stop'
if ([Security.Principal.WindowsIdentity]::GetCurrent().Name -eq "$env:COMPUTERNAME\aiproxy") {
    throw 'Создавайте ярлыки на рабочем столе основного пользователя.'
}
$desktop = [Environment]::GetFolderPath('DesktopDirectory')
if (!$desktop) { throw 'Не найден рабочий стол.' }
if (!$ClaudeIcon) {
    $pkg = Get-AppxPackage -Name Claude | Where-Object PackageFamilyName -eq 'Claude_pzs8sxrjxfjjc' | Select-Object -First 1
    if ($pkg) { $ClaudeIcon = Join-Path $pkg.InstallLocation 'app\Claude.exe' }
}
$icons = [ordered]@{
    'Claude (aiproxy)' = $ClaudeIcon
    'Терминал (aiproxy)' = "$PSHOME\powershell.exe"
    'Проверка киллсвитча' = "$env:SystemRoot\System32\FirewallControlPanel.dll"
}
if ($IncludeBrave) { $icons['Brave (aiproxy)'] = "$env:ProgramFiles\BraveSoftware\Brave-Browser\Application\brave.exe" }
if ($IncludeAntigravity) { $icons['Antigravity (aiproxy)'] = "$env:LOCALAPPDATA\Programs\Antigravity\Antigravity.exe" }
foreach ($name in $icons.Keys) {
    $cmd = Join-Path $PSScriptRoot "$name.cmd"
    $path = Join-Path $desktop "$name.lnk"
    if (!(Test-Path -LiteralPath $cmd -PathType Leaf)) { throw "Нет $cmd" }
    if ($PSCmdlet.ShouldProcess($path, 'Создать или обновить ярлык')) {
        $shell = New-Object -ComObject WScript.Shell
        $link = $shell.CreateShortcut($path)
        if ((Test-Path -LiteralPath $path) -and ($link.TargetPath -ne $cmd -or $link.Arguments)) {
            throw "Существующий ярлык ведёт на другую команду: $path"
        }
        $link.TargetPath = $cmd
        $link.WorkingDirectory = $PSScriptRoot
        $icon = $icons[$name]
        if ($icon -and (Test-Path -LiteralPath $icon -PathType Leaf)) { $link.IconLocation = "$icon,0" }
        else { Write-Warning "Значок для $name недоступен. Для Claude можно указать -ClaudeIcon." }
        $link.Save()
        if ($shell.CreateShortcut($path).TargetPath -ne $cmd) { throw "Ошибка создания $path" }
    }
}
