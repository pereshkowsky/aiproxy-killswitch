$ErrorActionPreference = 'Stop'
if ([Security.Principal.WindowsIdentity]::GetCurrent().Name -ne "$env:COMPUTERNAME\aiproxy") {
    throw 'Запустите скрипт из «Терминал (aiproxy).cmd».'
}

$editor = 'C:\Program Files\Notepad++\notepad++.exe'
if (!(Test-Path -LiteralPath $editor -PathType Leaf)) { throw 'Editor missing' }
Add-Type -Namespace DesktopFiles -Name Shell -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("shlwapi.dll",CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
public static extern int AssocQueryStringW(uint flags,uint type,string assoc,string verb,System.Text.StringBuilder result,ref uint length);
[System.Runtime.InteropServices.DllImport("shell32.dll")]
public static extern void SHChangeNotify(int change,uint flags,System.IntPtr first,System.IntPtr second);
'@
function Get-MarkdownEditor {
    $buffer = New-Object Text.StringBuilder 2048
    [uint32]$size = $buffer.Capacity
    $hr = [DesktopFiles.Shell]::AssocQueryStringW(0,2,'.md','open',$buffer,[ref]$size)
    if ($hr -ne 0) {throw "Association query HRESULT $hr"}
    return $buffer.ToString()
}
$previous = Get-MarkdownEditor
Write-Host "Before=$previous"
if ([IO.Path]::GetFileName($previous) -eq 'OpenWith.exe') {
    $root = [Microsoft.Win32.Registry]::CurrentUser
    $choice = $root.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.md\UserChoice')
    if ($choice -and $choice.GetValue('ProgId')) {throw 'Default Apps has an explicit Markdown choice'}
    $extension = $root.CreateSubKey('Software\Classes\.md')
    $original = $extension.GetValue('')
    Write-Host "Previous per-user ProgID=$original"
    $id = 'AIProxy.Markdown.NotepadPlusPlus'
    $command = $root.CreateSubKey("Software\Classes\$id\shell\open\command")
    try { $command.SetValue('',('"{0}" -multiInst -nosession "%1"' -f $editor)) } finally { $command.Dispose() }
    try { $extension.SetValue('',$id) } finally { $extension.Dispose() }
    [DesktopFiles.Shell]::SHChangeNotify(0x08000000,0,[IntPtr]::Zero,[IntPtr]::Zero)
}
$effective = Get-MarkdownEditor
Write-Host "After=$effective"
if ($effective -ne $editor) { throw 'Markdown association did not select installed Notepad++' }
