# Результаты тестов hy2-manager

**Дата прогона:** 17.12.2026 (два полных прогона; финальный — после исправления поля `remoteDNS`)
**Среда:** WSL1-дистрибутив `hy2test` (Ubuntu 24.04, python 3.12), Windows 10 хост.
**Версия скрипта:** `hy2-manager.sh` из этого коммита (LF, 137 487 байт).
**Коды выхода записаны ранером внутри Linux-среды в файл** (`RT_EXIT=0`, `FT_EXIT=0`) —
не по каналу вывода хоста, чтобы исключить искажение кода возврата при передаче.

---

## 1. Что и как запускалось

Команды (из корня репозитория, скрипты находят его сами из любого каталога):

```bash
bash tests/run_tests.sh      # bash -n, CRLF, shellcheck, selftest менеджера
bash tests/full_test.sh      # полный прогон в песочнице /tmp
```

Дополнительно (разовая проверка, вошла в full_test):

```bash
python3 xray_check.py        # скачивание Xray v26.11.9 + xray -test на сгенерированном конфиге
```

Версии реальных бинарников, использованных в проверках конфигов:

| Компонент | Версия | sha256 (первые 16) | Проверка суммы |
|---|---|---|---|
| hysteria | `app/v2.14.1` | `365d2ad2c8c3c531` | OK (из GitHub API) |
| Xray | `v26.11.9` | `b651f7e1d9966ee2` | OK (из GitHub API) |

---

## 2. run_tests.sh — РЕЗУЛЬТАТ: exit 0

```
ROOT=/mnt/c/.../hy2-manager
LF_ONLY
SYNTAX_OK          (bash -n hy2-manager.sh)
SHELLCHECK_OK      (shellcheck -S warning: hy2-manager.sh + tests/*.sh; локально 0.9.0, в CI 0.11.0)
```

Selftest (18 пунктов):

```
[+] [1] bash -n (синтаксис скрипта)
[+] [2] shellcheck (уровень warning)
[+] [3] extract_py: hy2.py чистый и проходит py_compile
[+] [4] argv-гигиена: пароль SOCKS5 не передаётся через argv/ps
[+] [5] парсер+генераторы (PASS=25)
[+] [6] hostport: IPv6 -> [2001:db8::1]:443
    [7] SKIP: port_busy_tcp (среда не позволяет наблюдать порты: WSL1)
[+] [8] генерация серверного конфига + валидация JSON
    [9] SKIP: живых конфигов ещё нет (не выполнялась установка)
[+] [10] права доступа (проверка от имени hysteria)
[+] [11] systemd-зависимости: Requires/BindsTo/wait-socks на месте
    [12] SKIP: нет юнитов (systemd недоступен в WSL1)
    [13] SKIP: WARP выключен или SOCKS5 не отвечает
    [14] SKIP: каскад не настроен или upstream не отвечает
    [15] SKIP: маршрут direct: нет пользователей или экземпляр не запущен
    [16] SKIP: маршрут warp: нет пользователей или экземпляр не запущен
    [17] SKIP: маршрут cascade: нет пользователей или экземпляр не запущен
    [18] SKIP: failover-тест (запусти: hy2-manager selftest --failover)
SELFTEST_EXIT=0
```

Внутри пункта [5] — 25 юнит-тестов `hy2.py selftest`: корректные/некорректные URI,
percent-encoded логин/пароль, IPv4/IPv6, порт 0, пара obfs/obfs-password, gecko
без подмены, insecure+pinSHA256, mask_uri без утечки секретов, b64reserved
(в т.ч. urlsafe), gen_client (вложенный `obfs.<type>.password`), gen_xray
(reserved, `remoteDNS` внутри WireGuard outbound, отсутствие верхнеуровневого
`dns`, отсутствие опечатки `dnsServers`), fail-closed серверных конфигов (warp/cascade — ровно один socks5
outbound, direct — без outbound'ов).

## 3. full_test.sh — РЕЗУЛЬТАТ: exit 0, FULL_TEST_OK

Песочница: `/tmp/hy2-fulltest.XXXXXX` (root 755, удаляется по trap). Реальные
`/etc/hysteria`, `/etc/systemd/system`, `/usr/local` не читаются и не пишутся —
все пути переопределены через `HY2_BASE`/`HY2_UNIT_DIR`/`HY2_LIB_DIR`/
`HY2_SELF_BIN`; в начале и в конце состояние системных каталогов сверяется
(«изоляция подтверждена»). Тест повторяемо безопасен.

```
[+] hy2.py извлечён (awk как у установщика), py_compile прошёл
[+] песочница: 3 пользователя (direct/warp/cascade) созданы в $HY2_BASE
[+] setup_dirs + write_units выполнены в песочнице (без systemd — daemon-reload пропущен честным guard'ом)
[+] systemd-зависимости: Requires/BindsTo/wait-socks на месте
[+] harden-директивы: User=hysteria, ProtectSystem=strict, ReadWritePaths=$BASE
CLI_CHECKS_OK — python-проверки:
    - obfs gecko и salamander: вложенная структура obfs.<type>.password,
      чужой вложенный блок отсутствует, плоской структуры нет;
    - obfs=pudding: генерация ОТКЛОНЕНА с ошибкой (конфиг не создан);
    - порт 0 — некорректный URI;
    - IPv6 -> server "[2001:db8::1]:9993"; права на клиентский конфиг 600;
    - percent-encoded логин/пароль (u%40mail.tv : p%40ss%3Aword);
    - fail-closed: direct без outbounds; warp/cascade — ровно один socks5;
      пароли пользователей подхвачены из файлов; секретов в stderr нет;
    - genxray: приватный ключ из окружения (не argv), reserved=[3,17,99],
      remoteDNS=["1.1.1.1"] ВНУТРИ WireGuard outbound, ключа dnsServers нет,
      верхнеуровневого "dns" нет;
    - maskuri не выдаёт пароль.

Реальные бинарники:
[+] hysteria app/v2.14.1 скачан, sha256 OK
[+] xray v26.11.9 скачан, sha256 OK
[+] hysteria(реальный) принял obfs=salamander (парсинг прошёл; далее падение
    только на недоступной сети песочницы — "connect error: timeout")
[+] hysteria(реальный) принял obfs=gecko (аналогично)
[+] hysteria(реальный) отверг obfs=pudding
    (invalid config: obfs.type: unsupported obfuscation type) —
    валидация типов в gen_client совпадает с поведением upstream
[+] hysteria(реальный) server принял конфиг direct  (стартовал до timeout)
[+] hysteria(реальный) server принял конфиг warp
[+] hysteria(реальный) server принял конфиг cascade
[+] xray(реальный) бинарник содержит json-тег remoteDNS (поле поддерживается)
[+] сгенерированный конфиг содержит settings.remoteDNS
[+] xray(реальный) -test принял WireGuard-конфиг (reserved + remoteDNS +
    noKernelTun): "Configuration OK." (в логе: "Using built-in TCP/IP stack")

Права:
[+] verify_service_read_access в песочнице: конфиги читает hysteria
[+] секреты users/ (700 root) пользователю hysteria недоступны

Контроль изоляции: системные каталоги не изменились
FULL_TEST_OK, exit 0
```

## 4. Что НЕ проверялось (нужен реальный VPS / второй сервер)

Честный список того, что автоматическими локальными тестами покрыть нельзя:

1. **Реальный трафик через пользовательские ссылки hysteria2** (`check-all`,
   `selftest` пункты 15–17): нужен установленный VPS с открытыми UDP-портами.
2. **WARP egress через Cloudflare** (`warp=on`, IP ≠ IP VPS): нужна регистрация
   wgcf с VPS и работающий UDP до endpoint'а Cloudflare.
3. **Каскад до второго сервера** и его egress: нужна вторая машина.
4. **Failover в реальном systemd** (`selftest --failover`): нужен systemd
   (WSL1 его не имеет; в CI GitHub Actions — контейнер без systemd).
5. **ACME/Let's Encrypt, UFW, автозапуск после перезагрузки**: только на VPS.

Эти пункты самотест помечает SKIP (не PASS) и явно перечисляет причину.

## 5. Исправленные в этом коммите дефекты

1. `tests/*.sh` теперь находят корень репозитория из любого каталога запуска
   (поиск `hy2-manager.sh` вверх от каталога скрипта).
2. `full_test.sh` полностью изолирован: песочница в /tmp, никакой записи в
   `/etc/hysteria` и `/etc/systemd/system`, системные пользователи не создаются,
   контроль изоляции до/после.
3. obfs-генерация приведена к официальной структуре Hysteria 2:
   `obfs.type` + вложенный `obfs.<type>.password` (salamander и gecko);
   неизвестные типы отклоняются с ошибкой. Подтверждено реальным hysteria
   v2.14.1 (см. выше).
4. `warp_setup()` / `cascade_setup_hy2()` / `cascade_setup_socks5()`: ошибка
   `sync_route` теперь приводит к ошибке всей операции (нельзя «успешно
   включить» WARP/каскад, если экземпляр не запустился).
5. `update_components()`: откатываются ВСЕ заменённые бинарники при любой
   ошибке замены, перезапуска или неактивности ЛЮБОЙ из служб (не только
   hy2-direct); итог операции — реальный успех/неуспех, а не скрытая ошибка.
6. Токен Cloudflare не передаётся в argv curl (заголовочный файл 600);
   приватный ключ WireGuard — через окружение; SOCKS5-ссылка с паролем —
   через stdin.
7. В Xray-конфиге поле DNS WireGuard outbound исправлено на `remoteDNS`
   (ранее ошибочно `dnsServers` — Xray молча игнорирует неизвестные поля,
   поэтому `xray -test` это не ловил; DNS уходил бы на системный резолвер
   VPS, т.е. мимо туннеля). Имя поля проверено по исходнику Xray-core
   (коммит 8822721443495f2e03a5eb468924d522b87d6b7d, ветка main):
   `infra/conf/wireguard.go`: `DNS []string \`json:"remoteDNS"\``;
   `proxy/wireguard/client.go`: `dns := conf.DNS` → `CreateNetTUN(..., dnses, ...)`
   — серверы из `remoteDNS` передаются в виртуальный TUN, DNS-запросы
   уходят внутрь туннеля WireGuard. Проверка на реальном бинарнике
   v26.11.9: json-тег `remoteDNS` присутствует в бинарнике (Go встраивает
   json-теги), сгенерированный конфиг содержит `settings.remoteDNS`,
   `xray -test` — "Configuration OK". Дополнительно `noKernelTun: true`
   (работает без /dev/net/tun и CAP_NET_ADMIN — важно для
   unprivileged-службы и LXC), верхнеуровневый `dns` отсутствует.
8. Добавлен workflow `.github/workflows/ci.yml`: bash -n, ShellCheck,
   py_compile извлечённого hy2.py, URI-тесты, генерация конфигов,
   песочный full_test — на каждый push/PR.
9. `TESTS.md` переписан по факту прогона; `run_tests.sh` больше не глотает
   код возврата selftest (раньше печатал `SELFTEST_EXIT=1`, а завершался 0).
10. `full_test.sh` шаг 7: запуск `run_tests.sh` исправлен — путь ищется
    относительно `SCRIPT_DIR` и `ROOT`, а не голым `bash run_tests.sh`
    (в чистой песочнице без корневой копии шаг падал с кодом 127; найдено
    и исправлено при повторном прогоне в свежей среде).
11. Побочно: убран UTF-8 BOM, испортивший бы извлечение hy2.py; исправлена
    проверка прав в песочнице (traverse-права).
12. CI-прогон поймал: имена шагов workflow с двоеточием внутри неэкранированного
    скаляра (`самотест:`, `песочница:`) ломали YAML — GitHub создавал run
    со статусом failure и без единого job'а ("mapping values are not allowed
    here" по PyYAML, строки 43/46). Шаги закавычены, YAML валидируется
    PyYAML перед публикацией.
13. CI-прогон поймал strict-ShellCheck 0.11.0 (локально стоял 0.9.0, и он
    проверял только hy2-manager.sh): SC2164 (`cd` без `|| exit` в обоих
    tests/*.sh), SC2010 (`ls | grep` в sys_state → заменён на find), SC2034
    (неиспользуемая REAL_OK). Исправлено; `run_tests.sh` теперь гоняет
    shellcheck по всем трём скриптам (паритет с CI), все локальные тесты
    после этого перегнаны заново — PASS.
14. CI поймал: `setup_dirs` делал `chown root:hysteria`, а на CI системного
    пользователя hysteria нет (в локальной песочнице WSL он был создан ранее).
    `HY_USER` теперь переопределяется через `HY2_USER` (единый стиль с
    остальными `HY2_*`), `full_test.sh` при отсутствии пользователя hysteria
    переключает проверку прав песочницы на существующего непривилегированного
    `nobody`; на реальной установке поведение прежнее — установщик создаёт
    пользователя hysteria. 
15. CI поймал ещё одно: проверка harden-директив юнитов искала литерал
    `User=hysteria`, а в песочнице CI служебный пользователь — daemon
    (фолбэк выше). Проверка теперь использует фактического пользователя
    (`User=$SVC_USER`). Итог: CI-прогон на GitHub Actions полностью зелёный
    (bash -n, ShellCheck 0.11.0, py_compile, самотест под sudo, полный
    песочный тест с реальными hysteria v2.14.1 и xray v26.11.9,
    проверка remoteDNS по бинарнику и конфигу, контроль изоляции).
