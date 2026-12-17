function Assert-ProjectPath([string]$Path, [string]$InstallDir) {
    if ($Path -notmatch '^[A-Za-z]:\\' -or $Path -match '(^|\\)\.\.?(\\|$)|~') {
        throw 'Укажите полный локальный путь без сокращений.'
    }
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if (!$item.PSIsContainer -or !$item.Parent) { throw 'Нужна отдельная папка.' }
    $full = $item.FullName.TrimEnd('\') + '\'
    $protected = $InstallDir.TrimEnd('\') + '\'
    foreach ($system in @($env:ProgramData, $env:SystemRoot, $env:ProgramFiles, [Environment]::GetFolderPath('ProgramFilesX86'), $InstallDir)) {
        if ($system -and $full.StartsWith(($system.TrimEnd('\') + '\'), 'OrdinalIgnoreCase')) { throw 'Защищённый каталог.' }
    }
    if ($protected.StartsWith($full,'OrdinalIgnoreCase') -or $full -match '^[a-z]:\\Users\\([^\\]+\\)?$') {
        throw 'Запрещено выдавать доступ к родителю установки или ко всему профилю.'
    }
    while ($null -ne $item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Путь содержит ссылку или junction.' }
        $item = $item.Parent
    }
}

function Grant-ProxyFolder([string]$Path, [string]$Sid, [ValidateSet('M','RX','R')][string]$Rights) {
    $dir = (Get-Item -LiteralPath $Path -Force -ErrorAction Stop).FullName
    & "$env:SystemRoot\System32\icacls.exe" $dir /grant "*$Sid`:(OI)(CI)$Rights" /Q | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Ошибка icacls ($LASTEXITCODE): $dir" }
    Write-Host "aiproxy $Rights — $dir"
}
