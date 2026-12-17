# aiproxy-killswitch

**EN (short):** Windows 11 recipe for running a desktop app (here: Claude Desktop, incl. Claude Code
and Cowork; also Antigravity) under a separate, non-admin local user `aiproxy` whose whole network
is forced through a local proxy (`127.0.0.1:2080`, e.g. Throne / sing-box / v2ray). If the proxy is
down, the app and everything it spawns loses direct Internet access (loopback remains available). Works even when a
third-party firewall (Kaspersky “Network Firewall”) owns the Windows Firewall rule category,
thanks to own persistent WFP filters. Scripts and docs are in Russian.

---

Рецепт для Windows 11: запустить приложение (здесь Claude Desktop вместе с Claude Code и Cowork,
а также Antigravity) от **отдельного обычного пользователя `aiproxy`**, у которого вся сеть идёт
только через локальный прокси `127.0.0.1:2080` (Throne / sing-box / v2ray и т. п.).
Прокси упал или выключен — у приложения и всех его дочерних процессов (скрипты, Python, Node,
PowerShell, git…) **нет прямого доступа в интернет**. Локальные соединения через loopback остаются доступны.

Код оставлен как есть — под Claude/Antigravity и пути `C:\AI-Tools\ai-proxy`. Для другого
приложения достаточно сделать свой `.cmd`-ярлык по образцу `Claude (aiproxy).cmd`.

> Установка меняет права на каталоги и сетевые фильтры Windows. По умолчанию setup выдаёт
> aiproxy право изменения на весь `C:\AI-Tools`. Укажите в `-ProjectDirs` только нужные рабочие
> папки. Храните скрипты установки вне папок с правом записи для aiproxy.
> Повышение прав требуется на шагах 1 и 3. См. [лицензию](LICENSE).

## Проверенная конфигурация

На исходном ПК использовались Windows 11 Pro 24H2, Kaspersky Plus с включённым «Сетевым экраном»,
Throne на `127.0.0.1:2080` и Claude Desktop (MSIX) от обычного локального пользователя `aiproxy`.
В этой конфигурации правило Windows Firewall получало `CategoryDisabled`. Прямые подключения
блокировали фильтры AIProxyUserGuard. Отключать Kaspersky для установки не требуется.

- В тестах от aiproxy прямые TCP по IPv4/IPv6 и UDP/DNS блокировались. Через Throne был виден
  внешний IP прокси. Отдельная проверка с выключенным Throne зафиксировала отказ запросов.
- В Brave от aiproxy обычная ссылка заработала после применения прокси через WinINet.
  Для локальных `.md` проверено открытие в Notepad++.
- Сторож подтвердил фильтр `cowork-svc.exe`. Сквозной выход из задачи Cowork нужно проверять отдельно.
  По одному статусу службы нельзя определить внешний IP внутри задачи.

На исходном ПК также были AIProxyPackageGuard, AIProxyClaudeDns и Sandboxie-Plus. Бокс
`AIProxyClaude` ограничен основным пользователем (`Enabled=y,<MainUser>`). Claude под aiproxy
работает вне этого бокса. Установщики этих дополнительных компонентов в комплект не входят.
Старые инструкции для агентов описывали промежуточные этапы. Для повторения используйте шаги
ниже и [результаты проверок](docs/MIGRATION.md#результаты-после-установки).

## Как это устроено

| Слой | Что делает | Файл |
|---|---|---|
| Пользователь `aiproxy` | обычный (не админ) пользователь; всё, что он запускает, отличимо по SID | `setup-aiproxy.ps1` |
| Правило Windows Firewall `KILLSWITCH aiproxy` | исходящие от SID aiproxy куда угодно, кроме 127.0.0.0/8 и ::1, — блок | `setup-aiproxy.ps1` |
| **AIProxyUserGuard** (WFP) | то же самое, но собственными постоянными фильтрами WFP по `ALE_USER_ID`. Нужен, если сторонний файрвол (Kaspersky) забрал у Windows категорию правил FIREWALL — тогда правила Windows Firewall не применяются (`EnforcementStatus=CategoryDisabled`) | `native/UserGuard.cpp` |
| Фильтр Cowork (WFP) | у ВМ Cowork нет сетевой карты: её сеть — gVisor внутри службы `cowork-svc.exe` (LocalSystem). Фильтр по `ALE_APP_ID` разрешает этой службе только loopback | `native/UserGuard.cpp` |
| Сторож (задача от SYSTEM) | каждые 10 с проверяет защиту aiproxy; пропала — `taskkill` всех процессов aiproxy. Каждые 2 с сверяет путь службы Cowork (меняется с каждой версией Claude) с фильтром и переустанавливает его, гася службу, пока фильтр не встал | `watchdog-aiproxy.ps1` |
| Права на папку | aiproxy может только читать скрипты (иначе процесс aiproxy подменил бы скрипт, который вы потом запустите от админа) | `harden-aiproxy.ps1` |
| Настройки aiproxy | `HTTP(S)_PROXY`, прокси Windows (его же берёт Cowork), `.curlrc` с `ssl-revoke-best-effort` (иначе curl/Schannel падает с кодом 35 на проверке отзыва сертификата) | `aiproxy-user-config.ps1` |
| Веб-ссылки из Claude | Применяет ручной прокси WinINet для приложений, которые используют системные настройки пользователя | `apply-aiproxy-browser-route.ps1` |
| Локальные файлы Markdown | Назначает Notepad++ для `.md`, когда Windows предлагает выбрать приложение | `repair-markdown-open.ps1` |
| Проверки | fail-closed статическая проверка + живые пробы прямого TCP v4/v6 и UDP/DNS | `check-firewall.ps1`, `test-killswitch.ps1`, `diag-killswitch.ps1`, `probe-box.js` |

## Установка

Для новой установки клонируйте в `C:\AI-Tools\ai-proxy` (пути в ярлыках и скриптах рассчитаны на это).
Установочный скрипт пересоздаёт ярлыки с локальными именами. Не публикуйте рабочую папку после установки.
Нужны: Windows 11 (проверено на Pro 24H2), Windows PowerShell 5.1, локальный прокси на `127.0.0.1:2080`,
для UserGuard — Visual Studio 2022 Build Tools (C++).

1. **Пользователь и правило** (PowerShell от администратора). Спросит пароль для aiproxy — его вводите
   только вы, нигде не храните в открытом виде:
   ```powershell
   powershell -ExecutionPolicy Bypass -File C:\AI-Tools\ai-proxy\setup-aiproxy.ps1 -ProjectDirs C:\AI-Tools\Projects
   ```
   Замените `C:\AI-Tools\Projects` на существующую папку рабочего проекта.
   Параметры: `-UserName`, `-ProxyPort`, `-ProjectDirs`, `-PythonDir`, `-SkipAntigravity`.
2. **Сборка UserGuard** (обычный `cmd`, без админа):
   ```powershell
   C:\AI-Tools\ai-proxy\native\build-user-guard.cmd
   ```
3. **Укрепление + UserGuard + Cowork + сторож** (от администратора, именно в повышенном окне —
   иначе WFP отвечает кодом 5):
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File C:\AI-Tools\ai-proxy\harden-aiproxy.ps1 -UserGuardBinary C:\AI-Tools\ai-proxy\native\AIProxyUserGuard.exe
   ```
   `-SkipFolderAcl` — не трогать права на папку (не рекомендуется).
4. **Проверка:** `Проверка киллсвитча.cmd` — с прокси и без. Ожидается: `[1] [2] [2b]` прямой выход
   заблокирован, `[3]` = IP прокси, без прокси — ошибка, `[6] Cowork` зелёный, итог «КИЛЛСВИТЧ РАБОТАЕТ».
   Сравнивайте IP вручную. Итоговый текст не сравнивает его с ожидаемым адресом. В строке
   `[0]` тест пишет `Enforced` при любом успешном результате `check-firewall.ps1`. Смотрите
   сообщение перед этой строкой, чтобы узнать, какая защита сработала.
5. **Ссылки из чата.** Откройте `Терминал (aiproxy).cmd`. В нём выполните
   `whoami` и убедитесь, что имя заканчивается на `\aiproxy`. Затем выполните
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\AI-Tools\ai-proxy\apply-aiproxy-browser-route.ps1
   ```
   Скрипт применяет ручной прокси `127.0.0.1:2080` для подключения Windows по умолчанию,
   отключая автоопределение и PAC для этого подключения. В этой сборке порт задан явно.
   Повторите шаг после повторной настройки профиля. Перезапустите браузер пользователя aiproxy.
   Если браузер игнорирует системный прокси, фильтр блокирует его прямые запросы.
   В Chromium это может выглядеть как `ERR_NETWORK_ACCESS_DENIED`.
6. **Claude.** Запустите `Установить Claude (aiproxy).cmd` для регистрации установленного
   пакета MSIX и затем `Claude (aiproxy).cmd`. Проверьте владельца через `whoami` внутри Code.
   Прямой запрос `curl.exe --noproxy "*" https://api.ipify.org` должен завершиться ошибкой,
   а `curl.exe https://api.ipify.org` должен вернуть внешний IP прокси.
   Для проверки Node выполните `node C:\AI-Tools\ai-proxy\probe-box.js`, ожидаемый код выхода 0.
   Откройте https://api.ipify.org по ссылке из Claude в браузере от aiproxy и сравните адрес.
   При отключённом прокси повторите запросы без кэша. Внешние сайты должны быть недоступны.
   Если виден прямой IP, прекратите работу и проверьте фильтры и владельца браузера.
7. **Вход через отдельный профиль Brave.** Укажите ожидаемый внешний IP прокси в
   `EXPECTED_IP` файла `brave-proxy-check.html` от имени владельца установки.
   В терминале aiproxy выполните
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\AI-Tools\ai-proxy\start-brave-aiproxy.ps1
   ```
   Этот запуск явно задаёт `--proxy-server`. Проверяйте обычные ссылки из чата отдельно.
8. **Файлы Markdown (по желанию).** Если Windows предлагает выбрать приложение для `.md`,
   установите Notepad++ в `C:\Program Files\Notepad++` и в терминале aiproxy выполните
   ```powershell
   powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\AI-Tools\ai-proxy\repair-markdown-open.ps1
   ```
   Нажмите на ссылку на доступный файл `.md`. Команда «Показать в проводнике» использует
   другой механизм. При разных владельцах Claude и Проводника Windows может вернуть `0x80070005`.

Подробности проверки приведены в [журнале внедрения](docs/MIGRATION.md) и
[разборе диагностики](docs/REVIEW-2026-12-09.md).

## Откат

Закройте приложения aiproxy и остановите Cowork перед снятием защиты. Сначала отключите сторожа
и дождитесь его остановки. Иначе он может переустановить фильтр службы.
Выполните команды в PowerShell от администратора.

```powershell
Stop-ScheduledTask -TaskName 'AIProxy Killswitch Watchdog'
Unregister-ScheduledTask -TaskName 'AIProxy Killswitch Watchdog' -Confirm:$false
& "C:\Program Files\AIProxy User Guard\AIProxyUserGuard.exe" remove aiproxy
& "C:\Program Files\AIProxy User Guard\AIProxyUserGuard.exe" cowork-remove
Remove-NetFirewallRule -DisplayName 'KILLSWITCH aiproxy'
```
Пользователя и папку `C:\ProgramData\AIProxyKillswitch` удаляйте вручную. Не снимайте фильтр Cowork,
пока служба CoworkVMService включена: иначе её трафик снова пойдёт напрямую.

## Ограничения (честно)

- Это защита от **утечки IP-адреса**, а не песочница: у aiproxy обычные права пользователя на свои файлы.
- Не покрыто: системные службы, которые работают не от aiproxy (DNS-клиент Windows, BITS, WER
  и т. п.) — имена, которые резолвятся через них, может видеть DNS провайдера.
- После обновления Claude служба Cowork может до ~2 с работать без фильтра, пока сторож не переставит
  его на новый путь (ВМ за это время не успевает загрузиться, но это не ноль).
- Cowork берёт прокси из настроек Windows пользователя, запустившего Claude. Без прокси в настройках
  ВМ Cowork останется без сети (так и задумано).
- Kaspersky: проверялось с Kaspersky Plus и включённым «Сетевым экраном». С другими сторонними
  файрволами арбитраж WFP может отличаться — проверяйте `test-killswitch.ps1`, а не верьте статусам.
- Скрипты рассчитаны на русскую Windows (вывод `taskkill`, `icacls`), но группы задаются по SID.
