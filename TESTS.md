# TESTS — hy2-manager: фактические результаты

Дата прогона: 17 декабря 2025 (системная дата тестовой машины).
Среда: **Ubuntu 24.04 LTS (WSL1, x86_64), Python 3.12.3, ShellCheck 0.9.0, qrencode 4.1.1**.

Команды прогона (воспроизведение):

```bash
# в Linux-песочнице (WSL1 Ubuntu 24.04, root):
apt-get install -y python3 shellcheck qrencode curl openssl ca-certificates unzip procps iproute2

useradd --system --no-create-home --shell /usr/sbin/nologin hysteria
mkdir -p /etc/hysteria/users/testuser /etc/hysteria/users/warpuser
printf 'SuperSecret123' > /etc/hysteria/users/testuser/pass; printf 'direct'  > /etc/hysteria/users/testuser/route
printf 'WarpPass456'   > /etc/hysteria/users/warpuser/pass;  printf 'warp'    > /etc/hysteria/users/warpuser/route
chown -R root:root /etc/hysteria; chmod 700 /etc/hysteria/users; chmod 600 /etc/hysteria/users/*/*

grep -v '^main "$@"$' hy2-manager.sh > /tmp/hy2lib.sh   # только для вызова write_units без systemd
bash -c 'source /tmp/hy2lib.sh; write_units' || true     # daemon-reload без systemd падает — ожидаемо

bash -n hy2-manager.sh
shellcheck -S warning hy2-manager.sh
bash hy2-manager.sh selftest
bash hy2-manager.sh selftest --failover
# + прямой CLI-прогон hy2.py (см. ниже)
```

---

## 1. Результаты `bash hy2-manager.sh selftest` (реальный вывод)

```
────────────────────────────────────────────────────────────
  SELFTEST hy2-manager
────────────────────────────────────────────────────────────
[+] [1] bash -n (синтаксис скрипта)
[+] [2] shellcheck (уровень warning)
[+] [3] extract_py: hy2.py чистый и проходит py_compile
[+] [4] argv-гигиена: пароль SOCKS5 не передаётся через argv/ps
[+] [5] парсер+генераторы (PASS=25)
[+] [6] hostport: IPv6 -> [2001:db8::1]:443
  [7] SKIP: port_busy_tcp (среда не позволяет наблюдать порты: WSL1/ограниченный контейнер)
[+] [8] генерация серверного конфига + валидация JSON
  [9] SKIP: живых конфигов ещё нет
[+] [10] права доступа (проверка от имени hysteria)
[+] [11] systemd-зависимости: Requires/BindsTo/wait-socks на месте
  [12] SKIP: нет юнитов: hy2-direct hy2-warp hy2-cascade hy2-upstream xray-warp (запусти install / WARP / каскад)
  [13] SKIP: WARP выключен или SOCKS5 не отвечает
  [14] SKIP: каскад не настроен или upstream не отвечает
  [15] SKIP: маршрут direct: нет пользователей или экземпляр не запущен
  [16] SKIP: маршрут warp: нет пользователей или экземпляр не запущен
  [17] SKIP: маршрут cascade: нет пользователей или экземпляр не запущен
  [18] SKIP: failover-тест (запусти: hy2-manager selftest --failover)
────────────────────────────────────────────────────────────
[+] SELFTEST: ошибок нет (skip = пункты, требующие настройки/сети)
```

`selftest --failover` в той же среде: EXIT=0, пункты 18–19 = SKIP (нет systemd), ошибок нет.

Код возврата: **0**. PASS = 9, SKIP = 9 (все SKIP — только из-за отсутствия systemd,
живой сети и возможности наблюдать порты в WSL1; на реальном VPS эти пункты выполняются).

## 2. Что покрыто юнит-тестами `py selftest` (25 PASS внутри пункта [5])

- корректные URI: `hysteria2://pass@host:443/?sni=...`, `hy2://`, без порта (по умолчанию 443);
- **percent-encoded логин/пароль**: `u%40mail.tv:p%40ss%3Aword` → `u@mail.tv` / `p@ss:word`;
- **IPv6**: `[2001:0DB8::1]:9993` → хост нормализуется в `2001:db8::1`;
- некорректные: чужая схема, пустой хост, порт 99999, пустой auth, пустая ссылка,
  порт `abc`, **порт `0` — ошибка**;
- **gecko**: `obfs=gecko` проходит как есть (без подмены на salamander);
- **пара obfs**: `obfs` без `obfs-password` (и наоборот) — ошибка;
- `insecure=1` + `pinSHA256` вместе — валидно;
- маскирование: `mask_uri` не выдаёт пароль и obfs-password;
- **b64reserved**: `AQID` → `[1,2,3]`, urlsafe-вариант → корректные байты;
- **gen_client_from_uri на IPv6-ссылке**: поле `server` = `[2001:db8::1]:9993`,
  тип obfs = `gecko`, sni подхвачен;
- **gen_xray**: `reserved` попадает в outbound, outbound единственный (wireguard),
  DNS настроен явно (`queryStrategy UseIPv4`, серверы 1.1.1.1/8.8.8.8);
- **fail-closed конфиги**: warp и cascade — ровно один socks5 outbound
  (`127.0.0.1:10808` / `127.0.0.1:1080`), direct — без outbounds вообще.

## 3. Дополнительные CLI-проверки (отдельный прогон, EXIT=0)

- `parsehy2` на gecko-ссылке → `obfs=gecko`;
- `genclient-from-uri` на IPv6+gecko+pin-ссылке → `server=[2001:db8::1]:9993`,
  `obfs.type=gecko`, `pinSHA256` на месте, права файла 600;
- **userpass подхватывается из файлов пользователей** (warpuser → `WarpPass456`);
- генерация **всех трёх** конфигов (direct/warp/cascade) без ошибок;
- `b64reserved AQID` → `[1,2,3]`;
- `genxray` с `--reserved 3,17,99` → `"reserved": [3,17,99]`; без флага — поля нет;
- `maskuri` не выдаёт пароль/obfs-password.

## 4. Проверка прав доступа (пункт [10], реальный runuser)

Пользователь `hysteria` создан, `/etc/hysteria/users` — 700 root:root:
`runuser -u hysteria -- test -r /etc/hysteria/users` → **запрещено** (секреты закрыты),
служебные конфиги, созданные с 640 root:hysteria, — читаемы. Проверка = PASS.

## 5. systemd-зависимости (пункт [11], проверка реальных юнитов)

Юниты сгенерированы `write_units` (эмуляция установки; `systemctl daemon-reload` в WSL1
недоступен — это ожидаемое падение вне systemd, файлы юнитов записаны):
`hy2-warp.service` содержит `Requires=xray-warp.service` + `BindsTo=xray-warp.service`;
`hy2-cascade.service` — `Requires=hy2-upstream.service` + `BindsTo=hy2-upstream.service`
+ `ExecStartPre=.../wait-socks 127.0.0.1 1080 120`. Проверка = PASS.

## 6. Чего НЕ мог проверить тестовый стенд (честно)

Эти пункты selftest в песочнице **пропущены (SKIP), а не пройдены**, и требуют реального
VPS / второго сервера:

1. **Живые systemd-службы** (активность, `systemctl cat`, автозапуск, bootcheck) — WSL1
   без systemd. Включая failover-тест `--failover` (остановка xray-warp/hy2-upstream
   должна останавливать hy2-warp/hy2-cascade и возвращать их при восстановлении).
2. **port_busy_tcp** — WSL1 не даёт ни netlink (`ss` не работает), ни /proc/net/tcp
   (пустой): наблюдать порты в этой среде физически нечем. На обычном Ubuntu этот
   пункт выполняется. Сама функция имеет fallback на /proc/net/tcp.
3. **Реальная регистрация Cloudflare WARP** (`wgcf register`, получение `client_id` →
   reserved) — сетевая операция с API Cloudflare; выполнима только на VPS.
4. **Реальный WARP-трафик**: trace через SOCKS5 с `warp=on` и внешним IP ≠ IP VPS.
5. **Реальный каскад**: egress IP второго сервера ≠ IP VPS (требует вставленной ссылки
   и работающего upstream).
6. **Три независимые проверки внешнего трафика** (`check-all`): direct = IP VPS,
   warp = Cloudflare, cascade = второй сервер — только на живых машинах.
7. **Let's Encrypt**: выпуск сертификата, DNS-проверка, продление, deploy-hook.
8. **Скачивание бинарников** с проверкой sha256 (GitHub API) — сетевая операция.

Механизмы, которые нельзя проверить без VPS, реализованы, но **не подтверждены живым
прогоном**: wgcf-регистрация, reserved из API Cloudflare, certbot, фактический egress.
Это будет видно сразу после установки: `sudo hy2-manager selftest && sudo hy2-manager check-all`.

## 7. История исправлений (по итогам проверки предыдущего ZIP)

| № | Дефект | Исправление | Подтверждение |
|---|---|---|---|
| 1 | extract_py включал строки heredoc | awk-фильтр по маркерам + `py_compile` извлечённого файла | selftest [3] |
| 2 | 700 root на warp/cascade-каталогах | 750 root:hysteria, конфиги 640, секреты 600 | selftest [10] |
| 3 | skip() читал $2 при одном аргументе | теперь `$1` | selftest EXIT=0 |
| 4 | парсер URI | percent-decode, нормализация IPv6, `[IPv6]:порт`, порт 0 = ошибка, gecko без подмены, пара obfs, insecure+pin | selftest [5], CLI |
| 5 | WARP без reserved | client_id из API → 3 байта → `--reserved` в genxray, remoteDNS + UseIPv4 | selftest [5], CLI |
| 6 | PASS при неопределённом IP VPS | явный FAIL в warp_trace_verify / cascade_check_egress / check_route / check_ip_routes | код, на VPS |
| 7 | скрытые ошибки установщика | без `|| true` вокруг запусков, обязательный direct проверяется, UFW/80 до certbot, verify_service_read_access | selftest [10] |
| 8 | update: rm старых бинарников | скачивание во tmp + sha256 + замена + rollback на `*.prev` | код, на VPS |
| 9 | пароль SOCKS5 мог попасть в argv | флаг `socks5_pass` удалён из genserver, только `socks5_pass_env` | selftest [4] |
| 10 | недостаточно автотестов | +12 пунктов selftest, см. выше | разделы 1–5 |
