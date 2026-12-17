$ErrorActionPreference = 'Stop'
if ([Security.Principal.WindowsIdentity]::GetCurrent().Name -ne "$env:COMPUTERNAME\aiproxy") {
    throw 'Запустите скрипт из «Терминал (aiproxy).cmd».'
}

$policy=Get-ItemProperty 'HKLM:\Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
if ($null -ne $policy.ProxySettingsPerUser -and $policy.ProxySettingsPerUser -eq 0){throw 'Machine-wide proxy policy in effect'}
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
public static class BrowserRoute {
    [StructLayout(LayoutKind.Explicit, Size=8)]
    struct Value { [FieldOffset(0)] public int Number; [FieldOffset(0)] public IntPtr Text; }
    [StructLayout(LayoutKind.Sequential)] struct Option { public int Id; public Value Data; }
    [StructLayout(LayoutKind.Sequential)] struct List { public int Size; public IntPtr Connection; public int Count, Error; public IntPtr Options; }
    [DllImport("wininet.dll",SetLastError=true,CharSet=CharSet.Unicode)]
    static extern bool InternetSetOptionW(IntPtr handle,int option,IntPtr data,int length);
    static void Set(int option,IntPtr data,int length) {
        if(!InternetSetOptionW(IntPtr.Zero,option,data,length)) throw new Win32Exception(Marshal.GetLastWin32Error());
    }
    public static void Apply(string proxy,string bypass) {
        IntPtr server=Marshal.StringToHGlobalUni(proxy),exceptions=Marshal.StringToHGlobalUni(bypass);
        int stride=Marshal.SizeOf(typeof(Option)),size=Marshal.SizeOf(typeof(List));
        IntPtr options=Marshal.AllocHGlobal(3*stride),list=Marshal.AllocHGlobal(size);
        try {
            Option[] entries={new Option{Id=1,Data=new Value{Number=2}},new Option{Id=2,Data=new Value{Text=server}},new Option{Id=3,Data=new Value{Text=exceptions}}};
            for(int i=0;i<entries.Length;i++) Marshal.StructureToPtr(entries[i],IntPtr.Add(options,i*stride),false);
            Marshal.StructureToPtr(new List{Size=size,Count=3,Options=options},list,false);
            Set(75,list,size); Set(39,IntPtr.Zero,0); Set(37,IntPtr.Zero,0);
        } finally { Marshal.FreeHGlobal(list); Marshal.FreeHGlobal(options); Marshal.FreeHGlobal(exceptions); Marshal.FreeHGlobal(server); }
    }
}
'@
[BrowserRoute]::Apply('127.0.0.1:2080','localhost;127.0.0.1;[::1]')
Write-Host 'WinINet: применён прокси 127.0.0.1:2080 для aiproxy.'
