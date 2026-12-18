# Hysteria 2 Manager — direct / WARP / cascade

Полностью переработанный менеджер Hysteria 2 для **Ubuntu Server 24.04 LTS (amd64)**.
Три независимых маршрута, три отдельных экземпляра Hysteria 2, три systemd-службы:

| Маршрут | UDP-порт | Как выходит трафик | Локальный SOCKS5 |
|---|---:|---|---|
| `direct`  | 443  | напрямую с этого VPS | — |
| `warp`    | 4443 | Cloudflare WARP (wgcf + Xray WireGuard) | 127.0.0.1:10808 |
| `cascade` | 8443 | второй сервер Hysteria 2 (одна ссылка) | 127.0.0.1:1080 |

**Fail-closed везде:** у `warp` и `cascade` в конфиге сервера — единственный outbound
(SOCKS5). Если туннель/upstream умер, пользователь теряет соединение, но **не** выходит
незаметно через IP VPS. systemd-зависимости (`Requires` + `BindsTo` + `ExecStartPre/Post`)
гарантируют, что `hy2-warp` не стартует без Xray, а `hy2-cascade` — без поднятого
upstream-клиента; после восстановления туннеля зависимые службы возвращаются автоматически.

Смена маршрута пользователя меняет порт в его ссылке — скрипт сразу показывает новую
ссылку и QR-код.

---

## 1. Чистая установка на Ubuntu Server 24.04

```bash
# скопировать файл на сервер, затем:
sudo bash hy2-manager.sh install
# или без аргумента — интерактивное меню:
sudo bash hy2-manager.sh
```

Скрипт сам:

1. ставит пакеты (`curl ca-certificates openssl qrencode iproute2 python3 unzip certbot`);
2. скачивает бинарники **только с официальных GitHub-релизов по зафиксированным тегам**
   (hysteria `app/v2.14.1`, Xray `v26.11.9`, wgcf `v2.3.1`), при этом sha256 каждой
   загрузки сверяется с digest из GitHub API того же тега. Сумма не сверилась или
   API недоступен → **установка прерывается**;
3. создаёт системного пользователя `hysteria` (службы работают не от root);
4. спрашивает тип TLS:
   - **Let's Encrypt**: домен вводится пользователем вручную; встроенного домена-примера
     или домена по умолчанию нет. Перед выпуском проверяется, что DNS A-запись указывает
     на публичный IPv4 сервера и что TCP/80 свободен. Один сертификат получают все три
     экземпляра; продление — `certbot.timer` + deploy-hook, который копирует новый
     сертификат и перезапускает службы;
   - **Самоподписанный (вариант по умолчанию)**: подходит для теста по IP без домена;
     ссылки выдаются с `pinSHA256` (и `insecure=1`, т.к. цепочку проверить нельзя — но
     голый `insecure` без отпечатка не используется);
5. спрашивает UDP-порты (проверяются на занятость);
6. настраивает UDP-буферы (`/etc/sysctl.d/99-hysteria.conf`), пишет 5 systemd-юнитов,
   устанавливает себя в `/usr/local/bin/hy2-manager`;
7. если активен UFW — открывает только нужные UDP-порты (и TCP/80 для ACME),
   **не включая UFW и не трогая существующие правила/SSH**;
8. создаёт первого пользователя и показывает ссылку/QR.

Сервер использует `auth.type: userpass`, поэтому ключ формируется как
`hysteria2://<username>:<password>@<host>:<порт>/?sni=...#имя-маршрут`.

После установки:

- открыть интерактивное меню: `sudo hy2-manager` (то же самое: `sudo hy2-manager menu`);
- запустить самопроверку: `sudo hy2-manager selftest`.

Для повторного входа в меню команда всегда одна: `sudo hy2-manager`.

## 2. Первичная настройка WARP (wgcf + Xray, без warp-cli)

Меню → **7) Управление WARP → 1)**, или `sudo hy2-manager warp-setup`.

Что происходит:

1. ставятся `wgcf` и `xray` (с проверкой sha256);
2. `wgcf register` — регистрация профиля Cloudflare WARP, `wgcf generate` — WireGuard-профиль
   (`/etc/hysteria/warp/wgcf-profile.conf`, права 600);
3. из `wgcf-account.toml` берутся `device_id`/`access_token`, из Cloudflare API
   (`GET /v0a5641/reg/<device_id>`) — `config.client_id`, который декодируется в
   **три reserved-байта** WireGuard-заголовка WARP. Без них Cloudflare часто отбрасывает
   пакеты, поэтому reserved обязательны и попадают в конфиг Xray (`"reserved": [..]`);
   если API не ответил — настройка WARP прерывается (fail-closed);
4. профиль разбирается, endpoint **принудительно резолвится в IPv4** (серверы без IPv6
   работают корректно) и генерируется `/etc/hysteria/warp/xray-config.json`:
   SOCKS5 `127.0.0.1:10808` → WireGuard outbound. DNS задан в самом WireGuard outbound
   как `remoteDNS: ["1.1.1.1"]`; `noKernelTun: true` использует встроенный netstack Xray.
   `queryStrategy` не задаётся: DNS обрабатывается WireGuard outbound и уходит через
   туннель, а не в системный резолвер VPS;
5. запускается `xray-warp.service`;
6. **настоящая проверка**: запрос `https://www.cloudflare.com/cdn-cgi/trace` через локальный
   SOCKS5 — требуется `warp=on`, наличие внешнего IP, публичный IP VPS должен быть
   определён, и внешний IP ≠ IP VPS. Если IP VPS определить не удалось — проверка
   считается НЕ ПРОЙДЕННОЙ (не PASS). Если проверка не прошла — маршрут
   `warp` остаётся остановлен.

Остальные пункты меню 7: статус, вкл/выкл, перерегистрация (`warp-setup force`),
перезапуск, логи, проверка реальной пользовательской ссылки маршрута warp.

CLI: `hy2-manager warp-setup | warp-status | warp-on | warp-off`.

Проверка того, что пользователь warp выходит именно через Cloudflare:

```bash
sudo hy2-manager check-route warp
# поднимает временного клиента Hysteria 2 с ключом реального пользователя,
# делает trace через его ссылку, ожидает warp=on и IP != IP VPS
```

## 3. Каскад одной ссылкой

Меню → **8) Настройка каскада → 1)**, вставить одну ссылку:

```
hysteria2://PASSWORD@second-server.example.com:443/?sni=second-server.example.com
```

Поддерживаются `hysteria2://` и `hy2://`. Разбор — через Python `urllib.parse`
(не bash-подстановки): URL-кодированные логин/пароль (percent-decode), формат `user:pass`,
домены, IPv4 и `[IPv6]` (нормализация и формат `[IPv6]:порт`), порт по умолчанию 443
(порт `0` — ошибка), `sni`, `insecure`, `obfs` (тип передаётся как есть — `salamander`,
`gecko`, ...), `obfs-password`, `pinSHA256`. `obfs` без `obfs-password` (и наоборот) —
ошибка разбора. Ссылка с `insecure=1` **без** `pinSHA256` принимается только после явного
подтверждения риска MITM. Параметр `ech` фиксируется как присутствующий и **безусловно
отклоняется до изменения конфигурации**: используемый клиент Hysteria 2 не поддерживает ECH,
и молча игнорировать его нельзя. Прочие неизвестные параметры показываются; продолжить,
игнорируя их, можно только после явного подтверждения.

Дальше скрипт сам: создаёт клиентский конфиг (`/etc/hysteria/cascade/upstream.json`),
запускает `hy2-upstream.service` (локальный SOCKS5 127.0.0.1:1080), проверяет
подключение и **фактический внешний IP через каскад** (должен отличаться от IP VPS).
Если egress не прошёл — каскад не включается (fail-closed). Ссылка хранится в
`upstream.uri` с правами 600; в статусе и логах показывается только маска
(`hysteria2://***@host:port/?sni=...`).

CLI: `hy2-manager cascade-setup`, `cascade-status`, `cascade-remove`.
Проверка реальным трафиком: `hy2-manager check-route cascade`.

Дополнительный режим — внешний SOCKS5 (пункт 2 меню), но основной — одна ссылка hy2.

## 4. Пользователи и ключи

- Меню 2 — создать (имя `A-Za-z0-9_.-`, до 32 символов; пароль генерируется автоматически);
- Меню 3 — удалить; Меню 4 — список (**пароли скрыты**, `********`);
- Меню 5 — ссылка + QR-код + файлы подписки (`/etc/hysteria/sub/*.raw|.b64`, права 600);
- Меню 6 — сменить маршрут (ссылка и порт обновляются автоматически);
- Показать пароль отдельно: `hy2-manager password ИМЯ`.

## 5. Порты и службы

**Снаружи (UDP):** 443 direct, 4443 warp, 8443 cascade (настраиваются). TCP/80 — только
для выпуска/продления Let's Encrypt.

**Только localhost (TCP):** 10808 (Xray→WARP), 1080 (upstream-клиент каскада).

| Служба | Роль | Зависимости |
|---|---|---|
| `hy2-direct` | сервер direct | — |
| `xray-warp` | WireGuard-туннель в WARP, SOCKS5 10808 | — |
| `hy2-warp` | сервер warp | `Requires`+`BindsTo` xray-warp |
| `hy2-upstream` | клиент ко второму серверу, SOCKS5 1080 | — |
| `hy2-cascade` | сервер cascade | `Requires`+`BindsTo` hy2-upstream, `ExecStartPre` ждёт 1080 |

Всё работает от пользователя `hysteria`, включено в автозапуск. Проверка после ребута:
`sudo hy2-manager bootcheck`.

**Файлы:** `/etc/hysteria/` — `manager.conf` (состояние, 600), `users/<имя>/{pass,route,created}`
(600, каталог `/etc/hysteria/users` — 700 root:root, службам пароли не видны),
`direct.json`, `warp.json`, `cascade.json` (640 root:hysteria — службы читают, писать не могут),
`tls/cert.pem` (644) `|key.pem` (640 root:hysteria), `warp/` и `cascade/` — каталоги 750
root:hysteria; секреты внутри — 600 root:root (`wgcf-account.toml`, `wgcf-profile.conf`,
`upstream.uri`, `socks5.pass`), служебные конфиги — 640 root:hysteria
(`xray-config.json`, `upstream.json`), `versions.lock`. Бэкапы: `/var/backups/hy2-manager/`
(600, последние 10).

После установки корректность прав проверяется от имени пользователя `hysteria`
(`verify_service_read_access`: конфиги читаемы, пароли пользователей — нет);
эта же проверка входит в selftest.

## 6. Обновление компонентов

`sudo hy2-manager update`: новые бинарники сначала скачиваются во временный каталог и
проверяются по sha256; текущие версии сохраняются как `*.prev`. После замены менеджер
перезапускает все включённые службы и проверяет, что каждая осталась `active`. При ошибке
перезапуска или неактивной службе запускается **автоматический откат**. Откат считается
успешным только если восстановлены все найденные `*.prev`, все включённые службы удалось
перезапустить и каждая снова `active`; иначе менеджер сообщает об ошибке отката. Ручное
восстановление: заменить соответствующие бинарники файлами `*.prev`, затем перезапустить
службы и проверить `systemctl is-active`.

Регрессионные тесты также проверяют формат `userpass`: в URI и во временном клиентском конфиге обязательно передаются и имя пользователя, и пароль.

## 7. Проверки

```bash
sudo hy2-manager selftest              # синтаксис, shellcheck*, извлечение hy2.py,
                                       # argv-гигиена, парсер URI, hostport, порты,
                                       # генерация всех конфигов, fail-closed,
                                       # права доступа (от имени hysteria),
                                       # systemd-зависимости юнитов, юниты,
                                       # WARP trace, каскад, трафик маршрутов
sudo hy2-manager selftest --failover   # + поведение при отключении WARP/upstream
sudo hy2-manager check-all             # внешний IP каждого маршрута реальным клиентом
sudo hy2-manager status                # сводка
```

(*) shellcheck, если установлен: `apt install shellcheck`.

Автоматические тесты (репозиторий):

```bash
bash tests/run_tests.sh    # bash -n, shellcheck, selftest (ищет корень сам)
bash tests/full_test.sh    # полный прогон в песочнице /tmp: генерация всех
                           # конфигов, юниты, права, реальные бинарники
                           # hysteria/xray (если скачаются), контроль изоляции
```

`full_test.sh` ничего не меняет в системе: все пути переопределяются через
`HY2_BASE`/`HY2_UNIT_DIR`/`HY2_LIB_DIR`, системные каталоги в начале и в конце
сравниваются, песочница удаляется. На каждый push в репозитории эти же проверки
запускает GitHub Actions (`.github/workflows/ci.yml`).

Фактические результаты последнего прогона в Linux — в `TESTS.md`.

Ожидаемые результаты `check-all`:
- **direct**: IP = публичный IP VPS;
- **warp**: `warp=on`, IP ≠ IP VPS;
- **cascade**: IP = egress второго сервера (≠ IP VPS).

## 8. Диагностика

```bash
systemctl status hy2-direct hy2-warp hy2-cascade hy2-upstream xray-warp
journalctl -u hy2-warp -n 100 --no-pager
journalctl -u xray-warp -n 100 --no-pager
journalctl -u hy2-upstream -n 100 --no-pager
ss -lunp | grep hysteria          # слушаются ли UDP-порты
ss -ltnp | grep -E '10808|1080'   # живы ли локальные SOCKS5
curl -s --socks5-hostname 127.0.0.1:10808 https://www.cloudflare.com/cdn-cgi/trace
curl -s --socks5-hostname 127.0.0.1:1080  https://www.cloudflare.com/cdn-cgi/trace
sudo hy2-manager bootcheck
sudo bash -n /usr/local/bin/hy2-manager   # синтаксис
sudo hy2-manager backup                   # перед любыми экспериментами
```

Типичные проблемы:
- **GitHub API недоступен при установке** — лимит запросов или блокировка; повторить позже
  (`unauthenticated limit` — 60 запросов/час на IP).
- **certbot не выпустил сертификат** — проверь A-запись (`dig +short домен`) и что TCP/80
  открыт в облачном firewall.
- **hy2-warp inactive после ребута** — xray-warp не смог поднять туннель; смотри
  `journalctl -u xray-warp`. Пока туннель мёртв, пользователи warp без выхода — это
  намеренно (fail-closed).
- **hy2-cascade inactive** — upstream-ссылка не работает; `journalctl -u hy2-upstream`,
  затем заново меню 8 → 1.

## 9. Ограничения / честные замечания

- upstream-ссылка с параметром `ech` отклоняется до изменения конфигурации: клиент Hysteria 2
  не поддерживает ECH; удалять этот параметр можно только если второй сервер действительно
  не требует ECH.
- Для первого запуска бинарников требуется доступ к `api.github.com` (проверка sha256).
- Параметр `mport` (мультипорт) upstream-ссылок не поддерживается и показывается как
  неподдерживаемый.
- Пароли нельзя восстановить: только показать (`password NAME`) или пересоздать пользователя.
