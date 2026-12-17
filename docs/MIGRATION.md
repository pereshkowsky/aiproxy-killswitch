# Переход на один Claude под пользователем aiproxy — 2026-12-10

> Архив прежней версии. Команды, сообщения проверок и варианты настройки ниже могут отличаться от текущих. Не выполняйте их как инструкцию. Используйте [INSTALL.md](../INSTALL.md).

> Это история внедрения. Актуальный порядок установки приведён в [README](../README.md#установка).
> Логи и локальные резервные копии в публикацию не входят.

## Что уже доказано (логи в `logs\`)
- С **выключенным** «Сетевым экраном» Kaspersky Windows Firewall применяет правило `KILLSWITCH aiproxy`:
  `PrimaryStatus OK`, `EnforcementStatus ProfileInactive,Enforced,Enforced,Enforced`, в WFP 6 блокирующих фильтров
  (`diag-20261210-000722.log`).
- Тесты от aiproxy (`test-20261210-001054.log` с Throne, `test-20261210-001130.log` без Throne): прямой TCP
  IPv4/IPv6 (80/443/853/8443) и UDP/DNS заблокированы; через Throne выходит <PROXY_IP>; без Throne сети нет.
- Код 35 у `curl.exe` объяснён: Schannel проверяет отзыв сертификата напрямую. Исправлено `.curlrc`
  (`ssl-revoke-best-effort`) для aiproxy; после этого `curl https://api.ipify.org` вернул <PROXY_IP>.
- Со **включённым** «Сетевым экраном» правила Windows Firewall не действуют: Kaspersky Plus держит категории 0,1,2
  (`diag-20261210-000339.log`).

## Новые файлы (написаны Claude, НЕ запускались — синтаксис не проверен)
| Файл | Назначение |
|---|---|
| `harden-aiproxy.ps1` | (админ) 1) папка `ai-proxy` — только чтение для aiproxy и его групп, запись только в `logs\`; владелец — Администраторы. 2) сторож в `C:\ProgramData\AIProxyKillswitch` + задача Планировщика от SYSTEM. 3) с `-UserGuardBinary` ставит WFP-фильтры UserGuard. |
| `watchdog-aiproxy.ps1` | сторож: каждые 10 с `check-firewall.ps1`; если защиты нет — `taskkill /F /T` всех процессов aiproxy; пишет `status.txt` и `watchdog.log`. |
| `native\UserGuard.cpp`, `native\build-user-guard.cmd` | WFP-фильтры по SID aiproxy (по образцу рабочего `PackageGuard.cpp` Codex): permit loopback, block всё остальное, слои ALE_AUTH_CONNECT/RECV_ACCEPT v4/v6, свой провайдер и подуровень. Не зависят от категорий Windows Firewall → позволяют держать «Сетевой экран» включённым. **Не собирался и не тестировался** (в боксе Sandboxie компилятор не запускается). |
| `check-firewall.ps1` (изменён) | проходит, если применяется правило Windows Firewall **или** `AIProxyUserGuard.exe check` успешен, **или** свежий (≤60 с) вердикт сторожа `OK` в `status.txt` (для не-админа). |

## Почему важна защита папки
Сейчас aiproxy имеет «Изменение» на `C:\AI-Tools` (так сделал setup) и, вероятно, через группу «Прошедшие проверку»
на всё в корне `C:\`. Процесс aiproxy (сам Claude или запущенный им скрипт) мог бы подменить `setup-aiproxy.ps1` /
`harden-aiproxy.ps1`, которые вы запускаете от администратора, и снять киллсвитч. `harden-aiproxy.ps1` это закрывает.
**Запустите его до первого запуска Claude под aiproxy.**

## Порядок действий
Все команды — в обычном Windows PowerShell из меню «Пуск» (не в терминале Claude: он в боксе Sandboxie).

### Фаза 1. Проверка синтаксиса (без админа)
```powershell
foreach ($f in 'check-firewall','test-killswitch','diag-killswitch','aiproxy-user-config','harden-aiproxy','watchdog-aiproxy') { $e=$null; [void][System.Management.Automation.Language.Parser]::ParseFile("C:\AI-Tools\ai-proxy\$f.ps1",[ref]$null,[ref]$e); $e | % { "$f : $_" } }
```
Ожидается пусто. Иначе — остановиться и исправить.

### Фаза 2. Укрепление + сторож («Сетевой экран» пока ВЫКЛЮЧЕН), от администратора
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File C:\AI-Tools\ai-proxy\harden-aiproxy.ps1
```
Проверить: в конце `== ГОТОВО`; `Get-Content C:\ProgramData\AIProxyKillswitch\watchdog.log -Tail 5` → строка `OK:`;
`Проверка киллсвитча.cmd` → «КИЛЛСВИТЧ РАБОТАЕТ».
Проверка сторожа (необязательно): открыть `Терминал (aiproxy).cmd`, включить «Сетевой экран» Kaspersky → в течение
~10 с окно терминала aiproxy должно закрыться, в `watchdog.log` — `ЗАЩИТЫ НЕТ` и `taskkill`. Выключить «Сетевой экран».

### Фаза 3 (по желанию). «Сетевой экран» Kaspersky включён + UserGuard
1. Сборка (обычный `cmd`, без админа): `C:\AI-Tools\ai-proxy\native\build-user-guard.cmd` → запомнить SHA256.
2. Установка (админ):
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File C:\AI-Tools\ai-proxy\harden-aiproxy.ps1 -UserGuardBinary C:\AI-Tools\ai-proxy\native\AIProxyUserGuard.exe
   ```
   Сверить SHA256; `install`/`check` должны дать `0x00000000`.
3. С ещё выключенным «Сетевым экраном»: `Проверка киллсвитча.cmd` — всё зелёное.
4. Включить «Сетевой экран», подождать 15 с, снова `Проверка киллсвитча.cmd`. Ожидается: `[0]` с текстом про UserGuard
   или сторожа, `[1]`, `[2]`, `[2b]` зелёные, `[3]` — IP прокси; `watchdog.log` остаётся `OK`.
   Повторить без Throne. Если `[1]`/`[2]`/`[2b]` красные — выключить «Сетевой экран» и прислать логи
   (откат фильтров: `& "C:\Program Files\AIProxy User Guard\AIProxyUserGuard.exe" remove aiproxy`).
5. Для разбора: `diag-killswitch.ps1` от админа + `netsh wfp show netevents file=C:\AI-Tools\ai-proxy\logs\netevents.xml`.

### Фаза 4. Один Claude — под aiproxy
1. Закончить работу в текущем Claude (<MainUser>) и полностью выйти из него (значок в трее → Выход).
2. SandMan → бокс `AIProxyClaude` → убрать `ForceProcess=*\WindowsApps\Claude_*__pzs8sxrjxfjjc\app\Claude.exe`
   (иначе Claude от aiproxy тоже попадёт в бокс и потеряет PowerShell/COM). Бокс пока не удалять.
3. Диспетчер задач → «Автозагрузка» → Claude у <MainUser> выключить.
4. **Cowork** (`CoworkVMService`, LocalSystem, вне любой защиты; трафик его ВМ не принадлежит aiproxy → реальный IP).
   Решение пользователя. Если Cowork не нужен (админ):
   `Stop-Service CoworkVMService; Set-Service CoworkVMService -StartupType Disabled`
5. `Установить Claude (aiproxy).cmd` → `logs\install-claude-*.log`: «Зарегистрирован» и «Алиас запуска есть».
6. `Claude (aiproxy).cmd` → вход (браузер откроется от aiproxy и пойдёт через Throne).
7. `Проверка киллсвитча.cmd` → в `[5]` есть `claude.exe ... user=<PC>\aiproxy`.
8. Сквозной тест во вкладке Code Claude (aiproxy):
   ```
   whoami
   curl.exe -s --noproxy "*" -m 8 https://api.ipify.org        (ожидается ошибка/пусто)
   curl.exe -s -m 15 https://api.ipify.org                     (<PROXY_IP>)
   python -c "import urllib.request;print(urllib.request.urlopen('https://api.ipify.org',timeout=15).read())"
   node C:\AI-Tools\ai-proxy\probe-box.js                       (код 0)
   powershell -NoProfile -Command "(New-Object -ComObject Scripting.FileSystemObject).GetTempName()"
   ```
9. Доступ к файлам: aiproxy пишет только в `C:\AI-Tools`. Для других проектов (админ):
   `icacls "E:\Путь\к\проекту" /grant aiproxy:(OI)(CI)M`. Не давать доступ к `C:\AI-Tools\ai-proxy` и к профилю <MainUser>.
10. Настройки Claude Code <MainUser> (`C:\Users\<MainUser>\.claude`: CLAUDE.md, settings, skills, memory) aiproxy не видит.
    Перенести нужное вручную в `C:\Users\aiproxy\.claude`, **без** файлов с учётными данными.

### Фаза 5. Выдержка и перезагрузка
Через 15–20 мин и после перезагрузки: `watchdog.log` (`OK`), `Get-ScheduledTask 'AIProxy Killswitch Watchdog'` (Running),
`Проверка киллсвитча.cmd` с Throne и без. После обновления ПРОГРАММЫ Kaspersky — повторить (он может вернуть «Сетевой экран»).

### Фаза 6. Уборка (только после зелёной фазы 5, решение пользователя)
- Боксы `AIProxyClaude`, `AIProxy`, `AIProxyTest` больше не нужны для Claude. `AIProxyNL` (Antigravity) — до переноса Antigravity.
- `AIProxyPackageGuard` (WFP по пакету Claude) и `AIProxyClaudeDns` — безвредны, дают доп. защиту; можно оставить.
- Antigravity: тот же путь (`Antigravity (aiproxy).cmd`, проверка `[5]` для `Antigravity.exe`/`language_server.exe`).

## Результат фазы 3 (2026-12-10 00:41–00:42)
UserGuard установлен (`install: 0x00000000`, нужен именно повышенный PowerShell). С ВКЛЮЧЁННЫМ «Сетевым экраном»
Kaspersky (categories=0,2,1, правило Windows CategoryDisabled) от aiproxy: `[1]`, `[2]`, `[2b]` заблокированы, `[3]`/`[4]` = <PROXY_IP>
через Throne; без Throne сети нет. `[0]` красный, потому что не-админ не читает WFP, а сторожа ещё нет. Лечится фазой 2
(`harden-aiproxy.ps1 -UserGuardBinary ...`; права на папку можно пропустить ключом `-SkipFolderAcl`).

## Результат фазы 2 (2026-12-10 00:45)
`harden-aiproxy.ps1 -UserGuardBinary ...` — `== ГОТОВО`. Папка ai-proxy: aiproxy и «Прошедшие проверку» = RX, <MainUser>/Админы/SYSTEM = F.
Сторож `AIProxy Killswitch Watchdog` Running; первые 11 с писал «ЗАЩИТЫ НЕТ» (UserGuard копировался в Program Files позже сторожа —
порядок шагов в скрипте стоит поменять), с 00:46:07 — `OK ... фильтры UserGuard на месте`. «Сетевой экран» Kaspersky ВКЛЮЧЁН.
SHA256 AIProxyUserGuard.exe: 94D1E9D75F5762076A2C8D0AAEA04BBC7C060EE1B7A5D23D42E720D2F45FF5DD.
После любой правки check-firewall.ps1 / watchdog-aiproxy.ps1 перезапустить harden-aiproxy.ps1 (сторож работает с копии в ProgramData).

## Cowork (план от 2026-12-10)
Почему отдельно: у ВМ Cowork нет сетевой карты — её сеть это gVisor внутри службы `cowork-svc.exe` (LocalSystem,
hvsock-порт 1024). Весь трафик ВМ выходит как соединения cowork-svc.exe от SYSTEM, фильтры aiproxy его не видят.
cowork-svc берёт прокси из настроек Windows пользователя, запустившего Claude (`WinHttpGetIEProxyConfigForCurrentUser`),
и сам переписывает прокси на 127.0.0.1 на свой host-NAT IP («Rewriting loopback proxy»). У aiproxy прокси 127.0.0.1:2080
уже задан (aiproxy-user-config.ps1) → ВМ пойдёт через Throne.

Что сделано:
- `AIProxyUserGuard.exe cowork-install|cowork-check <путь к cowork-svc.exe>` / `cowork-remove` — отдельный провайдер
  «AIProxy cowork killswitch», подуровень 0xfffa, фильтры по ALE_APP_ID: loopback — можно, остальное — блок.
  Пользовательская часть (install/check/remove) не изменилась: те же ключи, имена, вес.
- Сторож: каждые 2 с сверяет путь службы CoworkVMService (меняется с каждой версией Claude) с фильтром. Путь сменился
  или фильтр не подтверждён → останавливает службу, убивает cowork-svc.exe, переустанавливает фильтр; пока не встал —
  гасит службу на каждом такте. Полная перепроверка раз в 60 с. Пишет `cowork-status.txt`.
- harden-aiproxy.ps1: останавливает старого сторожа, ставит UserGuard, фильтр Cowork, затем сторожа (порядок исправлен).
- test-killswitch.ps1: строка `[6] Cowork` (по cowork-status.txt).

Остаточные риски: после обновления Claude новая служба может стартовать до ближайшего такта сторожа (≤2 с; ВМ грузится
дольше). Имена, которые ВМ резолвит, может видеть DNS провайдера (это не IP для Anthropic; через HTTP-прокси ВМ DNS не нужен).
Cowork из Claude под <MainUser> (без прокси в настройках Windows) после фильтра останется без сети — так и задумано.

Шаги:
1. `C:\AI-Tools\ai-proxy\native\build-user-guard.cmd` (обычный cmd).
2. Админ: `powershell -NoProfile -ExecutionPolicy Bypass -File C:\AI-Tools\ai-proxy\harden-aiproxy.ps1 -UserGuardBinary C:\AI-Tools\ai-proxy\native\AIProxyUserGuard.exe`
   Ожидается: `install`/`check` и `cowork-install`/`cowork-check` = 0x00000000, в хвосте лога сторожа `Cowork OK: фильтр для ...`.
3. `Проверка киллсвитча.cmd` → `[6] Cowork: фильтр подтверждён`, итог «КИЛЛСВИТЧ РАБОТАЕТ».
4. Живой тест Cowork — только после перехода на Claude под aiproxy (фаза 4): в задаче Cowork `curl https://api.ipify.org` →
   <PROXY_IP>; `curl --noproxy "*" https://api.ipify.org` → ошибка; без Throne — ошибка в обоих.

## Результаты после установки

- 10 декабря, 01:02. Установка и проверка обоих наборов WFP-фильтров завершились с кодом `0x00000000`.
- 10 декабря, 11:55 и 11:56. От `aiproxy` прямые TCP по IPv4/IPv6 и UDP/DNS блокировались.
  Запросы с явным прокси и через переменные окружения показали IP Throne. В обоих запусках
  сторож подтвердил фильтр Cowork. Тест без Throne из начала журнала проводился на более раннем этапе.
- 17 декабря. После старта сторож вновь подтвердил UserGuard при неприменяемом правиле Windows
  и фильтр службы для Claude `18.57950.2.0`. Включённый «Сетевой экран» Kaspersky сохранён.
  Проверка фильтра не заменяет тест запросов из задачи Cowork с прокси и без него.

## Открытие ссылок и файлов из Claude — 2026-12-11

### Сайты в браузере

Brave, запущенный приложением от `aiproxy` без `--proxy-server`, показывал
`ERR_NETWORK_ACCESS_DENIED`. В реестре были заданы `ProxyEnable=1` и `ProxyServer=127.0.0.1:2080`.
При этом `WinHttpGetIEProxyConfigForCurrentUser` возвращал автоопределение без адреса Throne.

[apply-aiproxy-browser-route.ps1](../apply-aiproxy-browser-route.ps1) вызывает
`InternetSetOptionW` для подключения по умолчанию. Он задаёт ручной прокси, исключает
`localhost`, `127.0.0.1` и `[::1]`, уведомляет приложения об изменении и обновляет настройки.
Скрипт проверяет учётную запись и останавливается при машинной политике общего прокси.
Запускайте его после настройки профиля из `Терминал (aiproxy).cmd`.

После применения API вернул адрес Throne с выключенным автоопределением. В том же процессе
Brave проверка показала `<PROXY_IP>`, затем целевой сайт загрузился. Прямой TCP вернул
`AccessDenied`. Отдельная проверка сайта через PowerShell получила HTTP 403, поэтому
результат браузера проверяли в самом Brave.

### Локальные ссылки

Для Markdown Windows возвращала `OpenWith.exe`. После регистрации команды Notepad++
`-multiInst -nosession "%1"` в профиле aiproxy штатное открытие файла запустило
редактор от aiproxy. [repair-markdown-open.ps1](../repair-markdown-open.ps1) воспроизводит
эту настройку. Диагностическое открытие конкретного документа в дистрибутив не входит.

При вызове «Показать в проводнике» чтение файла и разбор пути прошли успешно.
Вызовы `SHOpenFolderAndSelectItems` и `CoGetClassObject(ShellWindows)` вернули
`0x80070005` при разных владельцах Claude и Проводника. Экспериментальное отдельное
окно было убрано. Для вложений через «+» можно ввести полный путь к доступной папке.
Быстрый доступ показывает папки профиля aiproxy. Перетаскивание между пользователями
в этой конфигурации не заработало.
