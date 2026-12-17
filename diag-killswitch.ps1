#Requires -RunAsAdministrator
<#
  ТОЛЬКО ЧТЕНИЕ. Ничего не меняет ни в файрволе Windows, ни в Kaspersky, ни в WFP.
  Собирает доказательства: кто отключил категорию правил (CategoryDisabled/CategoryOff),
  попало ли правило 'KILLSWITCH aiproxy' в WFP и какие сторонние провайдеры WFP есть.

  Запуск (Windows PowerShell 5.1 от администратора):
    powershell -NoProfile -ExecutionPolicy Bypass -File C:\AI-Tools\ai-proxy\diag-killswitch.ps1
  Результат: C:\AI-Tools\ai-proxy\logs\diag-<время>.log и logs\wfp-filters-<время>.xml
#>
param([string]$RuleName = 'KILLSWITCH aiproxy', [string]$UserName = 'aiproxy')
$ErrorActionPreference = 'Continue'
$here  = Split-Path -Parent $MyInvocation.MyCommand.Path
$logs  = Join-Path $here 'logs'
$stamp = '{0:yyyyMMdd-HHmmss}' -f (Get-Date)
try { Start-Transcript -Path (Join-Path $logs "diag-$stamp.log") | Out-Null } catch {}
function Write-Section($t) { Write-Host "`n===== $t" -ForegroundColor Cyan }
function Try-Run([scriptblock]$b) { try { & $b | Out-String -Width 250 | Write-Host } catch { Write-Host "ОШИБКА: $($_.Exception.Message)" -ForegroundColor Red } }

Write-Section 'Система'
Try-Run { Get-CimInstance Win32_OperatingSystem | Format-List Caption, Version, BuildNumber, LastBootUpTime }
Try-Run { Get-ItemProperty 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue |
          Where-Object { $_.DisplayName -match 'Kaspersky' } | Format-Table DisplayName, DisplayVersion -AutoSize }

Write-Section 'Сторонние firewall-продукты, зарегистрированные в Windows Firewall (INetFwProducts)'
Write-Host 'RuleCategories: 0=BOOT 1=STEALTH 2=FIREWALL 3=CONSEC. Категория 2 у стороннего продукта => правила файрвола Windows не применяются.'
try {
    $prods = New-Object -ComObject HNetCfg.FwProducts
    Write-Host "Count = $($prods.Count)"
    foreach ($p in $prods) {
        Write-Host ("  {0} | categories={1} | exe={2}" -f $p.DisplayName, (@($p.RuleCategories) -join ','), $p.PathToSignedProductExe)
    }
} catch { Write-Host "ОШИБКА FwProducts: $($_.Exception.Message)" -ForegroundColor Red }

Write-Section 'Центр безопасности Windows (SecurityCenter2)'
Try-Run { Get-CimInstance -Namespace root\SecurityCenter2 -ClassName FirewallProduct  | Format-List displayName, productState, pathToSignedProductExe, timestamp }
Try-Run { Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct | Format-List displayName, productState, pathToSignedProductExe }

Write-Section 'Службы'
Try-Run { Get-Service MpsSvc, BFE, mpsdrv -ErrorAction SilentlyContinue | Format-Table Name, Status, StartType -AutoSize }

Write-Section 'Профили: PersistentStore vs ActiveStore'
Try-Run { Get-NetFirewallProfile -PolicyStore PersistentStore | Format-Table Name, Enabled, DefaultOutboundAction, AllowLocalFirewallRules -AutoSize }
Try-Run { Get-NetFirewallProfile -PolicyStore ActiveStore     | Format-Table Name, Enabled, DefaultOutboundAction, AllowLocalFirewallRules -AutoSize }
Try-Run { Get-NetConnectionProfile | Format-Table InterfaceAlias, NetworkCategory, IPv4Connectivity, IPv6Connectivity -AutoSize }
Try-Run { netsh advfirewall show allprofiles state }

Write-Section "Правило '$RuleName' (ActiveStore) со всеми фильтрами"
try {
    $r = @(Get-NetFirewallRule -PolicyStore ActiveStore -DisplayName $RuleName -ErrorAction Stop)
    Write-Host "Найдено в ActiveStore: $($r.Count)"
    foreach ($x in $r) {
        $x | Format-List Name, DisplayName, Enabled, Direction, Action, Profile, PrimaryStatus, Status,
                         @{n='EnforcementStatus';e={@($_.EnforcementStatus | ForEach-Object { "$_" }) -join ','}},
                         PolicyStoreSource, PolicyStoreSourceType | Out-String -Width 250 | Write-Host
        $x | Get-NetFirewallSecurityFilter    | Format-List LocalUser, RemoteUser, RemoteMachine, Authentication, Encryption | Out-String | Write-Host
        $x | Get-NetFirewallAddressFilter     | Format-List LocalAddress, RemoteAddress | Out-String -Width 250 | Write-Host
        $x | Get-NetFirewallApplicationFilter | Format-List Program, Package | Out-String | Write-Host
        $x | Get-NetFirewallPortFilter        | Format-List Protocol, LocalPort, RemotePort | Out-String | Write-Host
        $x | Get-NetFirewallInterfaceTypeFilter | Format-List InterfaceType | Out-String | Write-Host
    }
} catch { Write-Host "ОШИБКА: $($_.Exception.Message)" -ForegroundColor Red }
try { $sid = (New-Object Security.Principal.NTAccount("$env:COMPUTERNAME\$UserName")).Translate([Security.Principal.SecurityIdentifier]).Value; Write-Host "SID $UserName = $sid" } catch { Write-Host "SID $UserName не найден" }

Write-Section 'EnforcementStatus всех правил ActiveStore (если почти все CategoryDisabled — категория FIREWALL отдана стороннему продукту)'
Try-Run { Get-NetFirewallRule -PolicyStore ActiveStore | Where-Object Enabled -eq 'True' |
          Group-Object { "$($_.Direction)/$($_.Action)/" + (@($_.EnforcementStatus) -join ',') } |
          Sort-Object Count -Descending | Format-Table Count, Name -AutoSize }

Write-Section 'WFP: есть ли фильтры правила и чьи провайдеры (netsh wfp show filters)'
$xml = Join-Path $logs "wfp-filters-$stamp.xml"
try {
    Push-Location $logs
    netsh wfp show filters file="$xml" | Out-Null
    Pop-Location
    if (Test-Path $xml) {
        $w = New-Object Xml.XmlDocument; $w.Load($xml)
        $items = @($w.SelectNodes('//filters/item'))
        Write-Host "Всего WFP-фильтров: $($items.Count)  (файл $xml)"
        $ks = @($items | Where-Object { $_.displayData.name -like "*$RuleName*" -or $_.displayData.description -like "*$UserName*" })
        Write-Host "Фильтров с именем '$RuleName': $($ks.Count)  (0 => правило в WFP НЕ попало)"
        $ks | ForEach-Object { Write-Host ("  layer={0} action={1} weight={2} sublayer={3}" -f $_.layerKey, $_.action.type, $_.effectiveWeight.uint64, $_.subLayerKey) }
        Write-Host "`nФильтры по провайдерам (providerKey -> количество):"
        $items | Group-Object { if ($_.providerKey) { "$($_.providerKey)" } else { '(нет провайдера)' } } |
            Sort-Object Count -Descending | Format-Table Count, Name -AutoSize | Out-String | Write-Host
    } else { Write-Host 'netsh wfp show filters не создал файл' -ForegroundColor Red }
} catch { Write-Host "ОШИБКА WFP: $($_.Exception.Message)" -ForegroundColor Red; try { Pop-Location } catch {} }

Write-Section 'WFP: провайдеры и подуровни (ищем Kaspersky / Windows Firewall)'
$st = Join-Path $logs "wfp-state-$stamp.xml"
try {
    Push-Location $logs; netsh wfp show state file="$st" | Out-Null; Pop-Location
    if (Test-Path $st) {
        $s = New-Object Xml.XmlDocument; $s.Load($st)
        Write-Host 'Провайдеры:'
        $s.SelectNodes('//providers/item') | ForEach-Object { Write-Host ("  {0}  {1}  flags={2}" -f $_.providerKey, $_.displayData.name, ($_.flags.item -join ',')) }
        Write-Host 'Подуровни (weight — больше = раньше):'
        $s.SelectNodes('//subLayers/item') | Sort-Object { [int]$_.weight } -Descending |
            ForEach-Object { Write-Host ("  w={0,-6} {1}  {2}  provider={3}" -f $_.weight, $_.subLayerKey, $_.displayData.name, $_.providerKey) }
        Write-Host 'Callout-ы сторонних драйверов (имя содержит Kaspersky/KL):'
        $s.SelectNodes('//callouts/item') | Where-Object { $_.displayData.name -match 'Kaspersky|^kl|KLIF|klwfp' -or $_.displayData.description -match 'Kaspersky' } |
            ForEach-Object { Write-Host ("  {0} | layer={1}" -f $_.displayData.name, $_.applicableLayer) }
    }
} catch { Write-Host "ОШИБКА WFP state: $($_.Exception.Message)" -ForegroundColor Red; try { Pop-Location } catch {} }

Write-Section 'Перехват HTTPS Kaspersky (от текущего админа; только чтение сертификата)'
try {
    $tcp = New-Object Net.Sockets.TcpClient; $tcp.Connect('api.ipify.org', 443)
    $ssl = New-Object Net.Security.SslStream($tcp.GetStream(), $false, ([Net.Security.RemoteCertificateValidationCallback]{ $true }))
    $ssl.AuthenticateAsClient('api.ipify.org')
    $c = New-Object Security.Cryptography.X509Certificates.X509Certificate2 $ssl.RemoteCertificate
    Write-Host "Issuer: $($c.Issuer)"
    Write-Host '(Если Issuer содержит Kaspersky — Kaspersky перехватывает TLS и сам устанавливает исходящее соединение.)'
    $ssl.Dispose(); $tcp.Close()
} catch { Write-Host "ОШИБКА: $($_.Exception.Message)" -ForegroundColor Red }

Write-Host "`nГОТОВО. Ничего не изменено."
try { Stop-Transcript | Out-Null } catch {}
