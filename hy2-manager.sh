#!/usr/bin/env bash
# shellcheck shell=bash
# ============================================================================
#  hy2-manager — менеджер Hysteria 2: direct / WARP / cascade
#
#  Маршруты (3 независимых экземпляра сервера Hysteria 2):
#    direct  : UDP 443  -> выход напрямую с этого VPS
#    warp    : UDP 4443 -> выход через Cloudflare WARP (wgcf + Xray WireGuard,
#                         локальный SOCKS5 127.0.0.1:10808), fail-closed
#    cascade : UDP 8443 -> выход через второй сервер Hysteria 2 (ссылка
#                         hysteria2:// вставляется одной строкой; локальный
#                         SOCKS5 клиента 127.0.0.1:1080), fail-closed
#
#  Целевая ОС: Ubuntu Server 24.04 LTS (amd64), запуск: sudo bash hy2-manager.sh
#
#  Безопасность:
#    - set -Eeuo pipefail + ERR-trap;
#    - бинарники скачиваются с официальных GitHub-релизов ПО ЗАФИКСИРОВАННЫМ
#      тегам и проверяются по sha256, полученному из GitHub API того же тега;
#      при невозможности проверить сумму установка ПРЕРЫВАЕТСЯ;
#    - конфиги пишутся атомарно (tmp + rename) с резервной копией и откатом
#      при неудачном перезапуске службы;
#    - пароли пользователей не показываются в списках (только по запросу);
#    - upstream-ссылки каскада в логах/статусе маскируются.
# ============================================================================

set -Eeuo pipefail
umask 077

# ----------------------------------------------------------------------------
#  Константы (пути можно переопределить переменными HY2_* — используется
#  полным тестом для работы в песочнице, не трогая реальную систему)
# ----------------------------------------------------------------------------
BASE="${HY2_BASE:-/etc/hysteria}"
STATE_FILE="$BASE/manager.conf"
USERS_DIR="$BASE/users"
TLS_DIR="$BASE/tls"
WARP_DIR="$BASE/warp"
CASCADE_DIR="$BASE/cascade"
BACKUP_DIR="${HY2_BACKUP_DIR:-/var/backups/hy2-manager}"
LIB_DIR="${HY2_LIB_DIR:-/usr/local/lib/hy2-manager}"
SELF_BIN="${HY2_SELF_BIN:-/usr/local/bin/hy2-manager}"
UNIT_DIR="${HY2_UNIT_DIR:-/etc/systemd/system}"

HY_BIN="${HY2_HY_BIN:-/usr/local/bin/hysteria}"
XRAY_BIN="${HY2_XRAY_BIN:-/usr/local/bin/xray}"
WGCF_BIN="${HY2_WGCF_BIN:-/usr/local/bin/wgcf}"
# Custom wgcf is built from a pinned upstream commit with only ApiUrl changed.
WGCF_API_BIN="${HY2_WGCF_API_BIN:-$LIB_DIR/wgcf-api-devices}"
WGCF_API_MARKER="${HY2_WGCF_API_MARKER:-$LIB_DIR/wgcf-api-devices.commit}"
WGCF_SOURCE_COMMIT="de6bba7147dc965a1b8e4de113a709750697ccea"
WGCF_API_HOST="api.devices.cloudflare.com"
GO_TOOLCHAIN_VERSION="1.27.5"
GO_TOOLCHAIN_SHA256="174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"
HY_USER="${HY2_USER:-hysteria}"

PORT_DIRECT=443
PORT_WARP=4443
PORT_CASCADE=8443
WARP_SOCKS_PORT=10808
CASCADE_SOCKS_PORT=1080
MASQUERADE_URL="https://www.bing.com/"

# Зафиксированные версии (можно переопределить переменными окружения при запуске).
VER_HYSTERIA="${HY2_HYSTERIA_VERSION:-app/v2.14.1}"
VER_XRAY="${HY2_XRAY_VERSION:-v26.11.9}"
VER_WGCF="${HY2_WGCF_VERSION:-v2.3.1}"

SELF_PATH="${BASH_SOURCE[0]}"

if [ -t 1 ]; then
  R=$'\e[0m'; B=$'\e[1m'; RED=$'\e[31m'; GRN=$'\e[32m'; YEL=$'\e[33m'
  BLU=$'\e[34m'; CYN=$'\e[36m'
else
  R=""; B=""; RED=""; GRN=""; YEL=""; BLU=""; CYN=""
fi

info(){ echo -e "${CYN}[*]${R} $*"; }
ok(){   echo -e "${GRN}[+]${R} $*"; }
warn(){ echo -e "${YEL}[!]${R} $*" >&2; }
err(){  echo -e "${RED}[-]${R} $*" >&2; }
line(){ echo -e "${BLU}────────────────────────────────────────────────────────────${R}"; }
pause(){ read -r -p "  Enter..." _ || true; }

require_root(){
  [ "$(id -u)" -eq 0 ] || { err "Запусти от root: sudo bash $SELF_PATH"; exit 1; }
}

on_err(){
  local rc=$?
  case "$BASH_COMMAND" in
    # осознанный возврат кода ошибки (например, selftest) — не отчёт об ошибке
    return*) ;;
    *) err "Ошибка (код $rc) в команде: ${BASH_COMMAND}  [${BASH_SOURCE[1]:-?}:${BASH_LINENO[0]:-?}]" ;;
  esac
}
trap on_err ERR

die(){ err "$*"; exit 1; }

header(){
  echo
  echo -e "${CYN}${B}  ╭──────────────────────────────────────────────────────╮${R}"
  echo -e "${CYN}${B}  │   Hysteria 2 Manager · direct · WARP · cascade       │${R}"
  echo -e "${CYN}${B}  ╰──────────────────────────────────────────────────────╯${R}"
  echo
}

# ----------------------------------------------------------------------------
#  Python-хелпер (единственный источник разбора URI и генерации конфигов).
#  Хранится встроенным в этот скрипт между маркерами и извлекается при
#  установке в $LIB_DIR/hy2.py. Здесь он объявлен «мёртвым» heredoc'ом,
#  который bash никогда не исполняет.
# ----------------------------------------------------------------------------
#__HY2PY_BEGIN__
cat <<'HY2PY_EOF' >/dev/null
#!/usr/bin/env python3
"""hy2.py — разбор hysteria2:// URI и безопасная генерация JSON-конфигов.

JSON является подмножеством YAML, поэтому Hysteria 2 читает эти файлы без
конвертации. Все записи атомарны (tmp + os.replace), пароли в argv не
передаются — читаются из файлов или stdin.
"""

import base64
import io
import ipaddress
import json
import os
import socket
import sys
import tempfile
from urllib.parse import parse_qsl, quote, unquote, urlsplit

SUPPORTED_PARAMS = ("sni", "insecure", "obfs", "obfs-password", "pinSHA256")


def atomic_write(path, data, mode=0o640):
    d = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp = tempfile.mkstemp(prefix=".hy2tmp-", dir=d)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def emit(obj):
    print(json.dumps(obj, ensure_ascii=False))


# ---------------------------------------------------------------- parse URI --
def parse_hy2(uri):
    """Разбирает hysteria2:// / hy2:// ссылку. Возвращает словарь-отчёт."""
    res = {
        "ok": False, "scheme": None, "host": None, "port": None,
        "username": None, "password": None, "sni": None, "insecure": False,
        "pinSHA256": None, "obfs": None, "obfs_password": None, "ech": None,
        "ech_present": False,
        "unknown_params": [], "fragment": None, "error": None,
    }
    if not uri or not isinstance(uri, str):
        res["error"] = "пустая ссылка"
        return res
    uri = uri.strip()
    if any(ch in uri for ch in "\t\r\n"):
        res["error"] = "в ссылке недопустимые управляющие символы"
        return res
    try:
        u = urlsplit(uri)
    except ValueError as e:
        res["error"] = "некорректный URI: %s" % e
        return res
    scheme = (u.scheme or "").lower()
    if scheme not in ("hysteria2", "hy2"):
        res["error"] = "не та схема: %r (нужна hysteria2:// или hy2://)" % scheme
        return res
    res["scheme"] = scheme
    try:
        host = u.hostname
        port = u.port
    except ValueError as e:
        res["error"] = "некорректный хост/порт: %s" % e
        return res
    if not host:
        res["error"] = "не найден хост сервера"
        return res
    # нормализация IPv4/IPv6 (нижний регистр, сжатая запись ::)
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        pass  # домен — оставляем как есть
    res["host"] = host
    # порт по умолчанию 443, но порт 0 — явная ошибка, а не «по умолчанию»
    if port is None:
        port = 443
    elif port == 0:
        res["error"] = "порт 0 недопустим"
        return res
    res["port"] = port
    # username/password из urlsplit НЕ декодированы — декодируем percent-encoding
    user = unquote(u.username) if u.username is not None else None
    pwd = unquote(u.password) if u.password is not None else None
    if user == "":
        user = None
    if pwd is None and user is not None:
        # формат hysteria2://PASSWORD@host — всё до @ считается паролем
        pwd, user = user, None
    res["username"], res["password"] = user, pwd
    for k, v in parse_qsl(u.query, keep_blank_values=True):
        if k == "sni":
            res["sni"] = v or None
        elif k == "insecure":
            res["insecure"] = v in ("1", "true", "yes")
        elif k == "pinSHA256":
            res["pinSHA256"] = v or None
        elif k == "obfs":
            res["obfs"] = v or None
        elif k == "obfs-password":
            res["obfs_password"] = v or None
        elif k == "ech":
            # сам факт присутствия ech фиксируется даже с пустым значением:
            # решение «продолжать или нет» принимает вызывающий код, а не парсер
            res["ech_present"] = True
            res["ech"] = v or None
        else:
            res["unknown_params"].append(k)
    res["fragment"] = u.fragment or None
    if not res["password"]:
        res["error"] = "не найден пароль (auth) в ссылке"
        return res
    # obfs и obfs-password имеют смысл только в паре
    if (res["obfs"] is None) != (res["obfs_password"] is None):
        res["error"] = ("obfs указан без obfs-password" if res["obfs"]
                        else "obfs-password указан без obfs")
        return res
    if not (0 < res["port"] < 65536):
        res["error"] = "некорректный порт %s" % res["port"]
        return res
    if not res["sni"]:
        res["sni"] = res["host"]
    res["ok"] = True
    return res


def mask_uri(uri):
    """Маскированная ссылка для показа в логах/статусе."""
    p = parse_hy2(uri)
    if not p["ok"]:
        return "<не удалось разобрать ссылку: %s>" % (p["error"] or "?")
    if p["username"]:
        auth = quote(p["username"], safe="") + ":***"
    else:
        auth = "***"
    q = []
    if p["sni"]:
        q.append("sni=" + p["sni"])
    if p["insecure"]:
        q.append("insecure=1")
    if p["pinSHA256"]:
        q.append("pinSHA256=***")
    if p["obfs"]:
        q.append("obfs=" + p["obfs"])
    if p["obfs_password"]:
        q.append("obfs-password=***")
    if p["ech"]:
        q.append("ech=***")
    host = p["host"]
    if ":" in host:
        host = "[%s]" % host
    frag = "#%s" % p["fragment"] if p["fragment"] else ""
    return "%s://%s@%s:%s/?%s%s" % (p["scheme"], auth, host, p["port"],
                                    "&".join(q), frag)


# ------------------------------------------------------------ config writers --
def gen_server(spec):
    cfg = {
        "listen": ":%d" % int(spec["listen_port"]),
        "quic": {
            "initStreamReceiveWindow": 8388608,
            "maxStreamReceiveWindow": 8388608,
            "initConnReceiveWindow": 20971520,
            "maxConnReceiveWindow": 20971520,
        },
        "tls": {"cert": spec["tls_cert"], "key": spec["tls_key"]},
        "auth": {"type": "userpass", "userpass": users_of(spec)},
        "masquerade": {
            "type": "proxy",
            "proxy": {
                "url": spec.get("masquerade_url", "https://www.bing.com/"),
                "rewriteHost": True,
            },
        },
    }
    if spec.get("socks5"):
        s5 = {"addr": spec["socks5"]}
        if spec.get("socks5_user"):
            s5["username"] = spec["socks5_user"]
        if spec.get("socks5_pass_env"):
            # пароль внешнего SOCKS5 передаётся только через окружение
            # (в argv и ps он не виден); флага с паролем в argv не существует
            s5["password"] = os.environ[spec["socks5_pass_env"]]
        # единственный outbound -> fail-closed: если SOCKS5 недоступен,
        # трафик пользователей НЕ пойдёт напрямую с VPS
        cfg["outbounds"] = [{"name": "out", "type": "socks5", "socks5": s5}]
    atomic_write(spec["out"], json.dumps(cfg, indent=2, ensure_ascii=False) + "\n")


def users_of(spec):
    """{имя: пароль} для маршрута; пароли читаются из файлов пользователей."""
    udir, route = spec["users_dir"], spec["route"]
    out = {}
    if not os.path.isdir(udir):
        return out
    for name in sorted(os.listdir(udir)):
        d = os.path.join(udir, name)
        if not os.path.isdir(d):
            continue
        rfile = os.path.join(d, "route")
        pfile = os.path.join(d, "pass")
        try:
            r = open(rfile, encoding="utf-8").read().strip() if os.path.exists(rfile) else "direct"
            if r != route:
                continue
            pw = open(pfile, encoding="utf-8").read().strip()
        except OSError as e:
            raise SystemExit("не удалось прочитать данные пользователя %s: %s" % (name, e))
        if not pw:
            raise SystemExit("пустой пароль у пользователя %s" % name)
        out[name] = pw
    return out


def gen_client(spec):
    tls = {"sni": spec.get("sni")}
    if spec.get("insecure"):
        tls["insecure"] = True
    if spec.get("pin_sha256"):
        tls["pinSHA256"] = spec["pin_sha256"]
    cfg = {"server": spec["server"], "auth": spec["auth"], "tls": tls}
    if spec.get("obfs"):
        # официальная структура Hysteria 2: obfs.<type>.password (вложенный
        # блок называется так же, как type: salamander или gecko).
        # Тип передаётся как есть — подмена gecko на salamander недопустима,
        # иначе upstream не примет соединение. Неизвестный тип — ошибка:
        # заведомо нерабочее подключение не создаём (fail-closed).
        t = str(spec["obfs"])
        if t not in ("salamander", "gecko"):
            raise SystemExit(
                "obfs.type %r не поддерживается (ожидается salamander или gecko) "
                "— конфиг не создан" % t)
        cfg["obfs"] = {"type": t, t: {"password": spec.get("obfs_password", "")}}
    s5 = {"listen": spec.get("socks_listen", "127.0.0.1:1080")}
    if spec.get("socks_user"):
        s5["username"] = spec["socks_user"]
    if spec.get("socks_pass"):
        s5["password"] = spec["socks_pass"]
    cfg["socks5"] = s5
    atomic_write(spec["out"], json.dumps(cfg, indent=2, ensure_ascii=False) + "\n", mode=0o600)


def gen_client_from_uri(spec):
    """Клиентский конфиг из upstream-ссылки. Ссылка читается из файла (chmod 600),
    пароль в argv не попадает."""
    with open(spec["uri_file"], encoding="utf-8") as f:
        p = parse_hy2(f.read())
    if not p["ok"]:
        raise SystemExit("upstream-ссылка некорректна: %s" % p["error"])
    auth = p["password"]
    if p["username"]:
        auth = "%s:%s" % (p["username"], p["password"])
    gen_client({
        "out": spec["out"],
        # IPv6-хост в формате [IPv6]:порт (hostport), иначе hysteria2 не поймёт
        "server": hostport(p["host"], p["port"]),
        "auth": auth,
        "sni": p["sni"],
        "insecure": p["insecure"],
        "pin_sha256": p["pinSHA256"],
        "obfs": p["obfs"],
        "obfs_password": p["obfs_password"],
        "socks_listen": spec.get("socks_listen", "127.0.0.1:1080"),
    })
    return p


def gen_client_from_user(spec):
    """Клиентский конфиг для реальной проверки маршрута; пароль читается из
    stdin, чтобы не попадать в argv/ps."""
    auth = sys.stdin.read().strip()
    if not auth:
        raise SystemExit("пустой auth для клиентского конфига")
    gen_client({
        "out": spec["out"],
        "server": spec["server"],
        "auth": auth,
        "sni": spec["sni"],
        "insecure": bool(int(spec.get("insecure", "0"))),
        "pin_sha256": spec.get("pin") or None,
        "socks_listen": spec["socks_listen"],
    })


def gen_xray(spec):
    """Xray: SOCKS5 127.0.0.1:<port> -> WireGuard (Cloudflare WARP).
    Единственный outbound => fail-closed. remoteDNS внутри WireGuard
    outbound: доменные цели резолвятся DNS-запросами, которые идут
    ПРЯМО ЧЕРЕЗ ТУННЕЛЬ. Имя поля проверено по исходнику Xray-core
    (infra/conf/wireguard.go: DNS []string `json:"remoteDNS"`;
    proxy/wireguard/client.go: dns := conf.DNS -> CreateNetTUN(..., dnses, ...),
    т.е. серверы remoteDNS передаются в виртуальный TUN туннеля).
    Неизвестные поля Xray молча игнорирует, поэтому опечатка вида
    "dnsServers" дала бы утечку DNS на системный резолвер. IPv4-сервер
    (1.1.1.1) — на машинах без рабочего IPv6; queryStrategy не задан,
    т.к. DNS обрабатывается самим outbound'ом, а не встроенным DNS Xray."""
    wg_settings = {
        "secretKey": spec["private_key"],
        # wgcf formats IPv4/IPv6 addresses as comma+space separated values.
        # Strip each prefix: Xray's netip.ParsePrefix rejects leading spaces.
        "address": [a.strip() for a in str(spec["addresses"]).split(",") if a.strip()],
        "peers": [{
            "publicKey": spec["peer_public_key"],
            "endpoint": spec["endpoint"],
            "allowedIPs": ["0.0.0.0/0", "::/0"],
        }],
        "mtu": int(spec.get("mtu", 1280)),
        # явный remoteDNS: резолвер внутри туннеля, не системный DNS VPS
        # (именно remoteDNS: json-тег поля DNS в infra/conf/wireguard.go)
        "remoteDNS": ["1.1.1.1"],
        # пользовательский netstack (gVisor) вместо /dev/net/tun: службы идут
        # от непривилегированного пользователя hysteria, а на LXC/OpenVZ
        # /dev/net/tun часто отсутствует. noKernelTun работает везде.
        "noKernelTun": True,
    }
    if spec.get("reserved"):
        # reserved-байты из client_id WARP — без них Cloudflare может
        # отбрасывать пакеты; обязательны для рабочего туннеля
        wg_settings["reserved"] = [int(x) for x in str(spec["reserved"]).split(",") if x.strip()]
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [{
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": int(spec["socks_port"]),
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
        }],
        "outbounds": [{
            "tag": "warp",
            "protocol": "wireguard",
            "settings": wg_settings,
        }],
        "routing": {"rules": [{"type": "field", "outboundTag": "warp", "network": "tcp,udp"}]},
    }
    atomic_write(spec["out"], json.dumps(cfg, indent=2) + "\n", mode=0o600)


def b64reserved_obj(b64s):
    """Декодирует client_id WARP (base64, в т.ч. urlsafe) в три reserved-байта."""
    s = str(b64s).strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    raw = base64.b64decode(s)
    if len(raw) != 3:
        raise SystemExit("client_id должен декодироваться в 3 байта, получено %d" % len(raw))
    return {"reserved": list(raw)}


def b64reserved(b64s):
    emit(b64reserved_obj(b64s))


def wgcf_parse(path):
    """Разбирает wgcf-profile.conf и резолвит endpoint строго в IPv4
    (на серверах без IPv6 WARP должен подниматься по IPv4)."""
    vals = {"private_key": None, "addresses": [], "peer_public_key": None,
            "endpoint": None, "endpoint_ipv4": None, "endpoint_port": None}
    section = None
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("["):
                section = line.strip("[]").lower()
                continue
            if "=" not in line:
                continue
            k, v = line.split("=", 1)
            k, v = k.strip().lower(), v.strip()
            if section == "interface":
                if k == "privatekey":
                    vals["private_key"] = v
                elif k == "address":
                    vals["addresses"].append(v)
            elif section == "peer":
                if k == "publickey":
                    vals["peer_public_key"] = v
                elif k == "endpoint":
                    vals["endpoint"] = v
    if not (vals["private_key"] and vals["peer_public_key"] and vals["endpoint"]):
        raise SystemExit("профиль wgcf неполный: нет ключей или endpoint")
    host, _, port = vals["endpoint"].rpartition(":")
    vals["endpoint_port"] = int(port)
    try:
        infos = socket.getaddrinfo(host, int(port), socket.AF_INET, socket.SOCK_DGRAM)
    except OSError as e:
        raise SystemExit("не удалось разрешить endpoint WARP (%s) в IPv4: %s" % (host, e))
    if not infos:
        raise SystemExit("endpoint WARP не имеет A-записи (IPv4): %s" % host)
    vals["endpoint_ipv4"] = "%s:%d" % (infos[0][4][0], int(port))
    emit(vals)


def check_json(paths):
    bad = 0
    for p in paths:
        try:
            with open(p, encoding="utf-8") as f:
                json.load(f)
            print("OK   %s" % p)
        except Exception as e:
            print("FAIL %s : %s" % (p, e))
            bad += 1
    sys.exit(1 if bad else 0)


def hostport(host, port):
    host = str(host)
    # нормализуем IP-литерал (например, 2001:0DB8::1 -> 2001:db8::1)
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if ":" in host and not host.startswith("["):
        host = "[%s]" % host
    return "%s:%s" % (host, port)


def selftest():
    """Юнит-тесты парсера URI (запускаются selftest'ом менеджера)."""
    cases = [
        # (uri, проверка: имя поля == значение)
        ("hysteria2://secretpw@example.com:443/?sni=example.com",
         {"ok": True, "host": "example.com", "port": 443, "username": None,
          "password": "secretpw", "sni": "example.com"}),
        # userpass URI обязана содержать username:password
        ("hysteria2://alice:secretpw@example.com:443/?sni=example.com",
         {"ok": True, "host": "example.com", "port": 443, "username": "alice",
          "password": "secretpw", "sni": "example.com"}),
        ("hy2://u%40mail.tv:p%40ss%3Aword@198.51.100.7:8443/?insecure=1#my-node",
         {"ok": True, "host": "198.51.100.7", "port": 8443,
          "username": "u@mail.tv", "password": "p@ss:word", "insecure": True,
          "fragment": "my-node"}),
        ("hysteria2://pw@[2001:0DB8::1]:9993/?sni=a.b&pinSHA256=AbCdEf&obfs=salamander&obfs-password=obspw",
         {"ok": True, "host": "2001:db8::1", "port": 9993, "password": "pw",
          "pinSHA256": "AbCdEf", "obfs": "salamander",
          "obfs_password": "obspw", "unknown_params": []}),
        ("hysteria2://justpass@myhost.example",
         {"ok": True, "host": "myhost.example", "port": 443,
          "username": None, "password": "justpass", "sni": "myhost.example"}),
        ("hysteria2://pw@host.example/?mport=20000-30000&sni=x.example",
         {"ok": True, "unknown_params": ["mport"], "sni": "x.example"}),
        # некорректные
        ("http://pw@host.example", {"ok": False}),
        ("hysteria2://pw@", {"ok": False}),
        ("hysteria2://pw@host.example:99999/", {"ok": False}),
        ("hysteria2://@host.example/", {"ok": False}),
        ("", {"ok": False}),
        ("hysteria2://pw@host.example:abc/", {"ok": False}),
        ("hysteria2://pw@host.example:0/", {"ok": False}),
        ("hysteria2://pw@h.example/?obfs=salamander", {"ok": False}),
        ("hysteria2://pw@h.example/?obfs-password=x", {"ok": False}),
        ("hysteria2://pw@h.example/?obfs=gecko", {"ok": False}),
        # gecko: тип обфускации проходит как есть, без подмены на salamander
        ("hysteria2://pw@h.example/?obfs=gecko&obfs-password=gp",
         {"ok": True, "obfs": "gecko", "obfs_password": "gp"}),
        ("hysteria2://pw@h.example/?insecure=1&pinSHA256=AbCdEf01",
         {"ok": True, "insecure": True, "pinSHA256": "AbCdEf01"}),
        # ech фиксируется как присутствующий (даже с пустым значением):
        # вызывающий код обязан отменить настройку, а не молча потерять параметр
        ("hysteria2://pw@h.example/?sni=h.example&ech=tok123&obfs=salamander&obfs-password=op",
         {"ok": True, "ech_present": True, "ech": "tok123", "obfs": "salamander"}),
        ("hysteria2://pw@h.example/?ech=", {"ok": True, "ech_present": True, "ech": None}),
    ]
    passed = failed = 0
    for uri, expect in cases:
        got = parse_hy2(uri)
        bad = [k for k, v in expect.items() if got.get(k) != v]
        if bad:
            failed += 1
            print("FAIL  %r  ->  %s" % (uri, {k: got.get(k) for k in bad}))
        else:
            passed += 1
    # маскировка не должна выдавать пароль
    m = mask_uri("hysteria2://topsecret@host.example/?sni=h&obfs-password=zz")
    if "topsecret" in m or "zz" in m.split("sni=")[0]:
        failed += 1
        print("FAIL  mask_uri выдаёт секреты: %s" % m)
    else:
        passed += 1

    # b64reserved: client_id -> три reserved-байта (base64 от [1,2,3] = "AQID")
    try:
        r = b64reserved_obj("AQID")
        if r.get("reserved") != [1, 2, 3]:
            failed += 1
            print("FAIL  b64reserved(AQID) != [1,2,3]: %r" % r)
        else:
            passed += 1
        r = b64reserved_obj("____")
        if r.get("reserved") != [255, 255, 255]:
            failed += 1
            print("FAIL  b64reserved urlsafe: %r" % r)
        else:
            passed += 1
    except Exception as e:
        failed += 1
        print("FAIL  b64reserved: %s" % e)

    # gen_client_from_uri: IPv6 -> server "[IPv6]:port", gecko не подменяется
    with tempfile.TemporaryDirectory() as td:
        upath = os.path.join(td, "u.uri")
        with open(upath, "w", encoding="utf-8") as tf:
            tf.write("hysteria2://alice:pw@[2001:0DB8::1]:9993/?sni=a.b&obfs=gecko&obfs-password=gp")
        outp = os.path.join(td, "c.json")
        try:
            gen_client_from_uri({"out": outp, "uri_file": upath,
                                 "socks_listen": "127.0.0.1:1080"})
            cfg = json.load(open(outp, encoding="utf-8"))
            bad = []
            if cfg.get("auth") != "alice:pw":
                bad.append("auth=%r (expected username:password)" % cfg.get("auth"))
            if cfg.get("server") != "[2001:db8::1]:9993":
                bad.append("server=%r" % cfg.get("server"))
            if cfg.get("obfs", {}).get("type") != "gecko":
                bad.append("obfs.type=%r" % cfg.get("obfs", {}).get("type"))
            # вложенная структура obfs.<type>.password
            if cfg.get("obfs", {}).get("gecko", {}).get("password") != "gp":
                bad.append("obfs.gecko.password=%r" % cfg.get("obfs", {}).get("gecko", {}))
            if cfg.get("tls", {}).get("sni") != "a.b":
                bad.append("tls.sni=%r" % cfg.get("tls", {}).get("sni"))
            if bad:
                failed += 1
                print("FAIL  gen_client_from_uri(IPv6/gecko): %s" % "; ".join(bad))
            else:
                passed += 1
        except Exception as e:
            failed += 1
            print("FAIL  gen_client_from_uri(IPv6/gecko/userpass): %s" % e)

    # Внутренний check_route использует тот же формат auth username:password.
    with tempfile.TemporaryDirectory() as td:
        outp = os.path.join(td, "user-client.json")
        old_stdin = sys.stdin
        try:
            sys.stdin = io.StringIO("alice:secretpw")
            gen_client_from_user({
                "out": outp, "server": "example.com:443", "sni": "example.com",
                "insecure": "0", "pin": "", "socks_listen": "127.0.0.1:19080",
            })
            cfg = json.load(open(outp, encoding="utf-8"))
            if cfg.get("auth") != "alice:secretpw":
                failed += 1
                print("FAIL  gen_client_from_user auth=%r" % cfg.get("auth"))
            else:
                passed += 1
        except Exception as e:
            failed += 1
            print("FAIL  gen_client_from_user(userpass): %s" % e)
        finally:
            sys.stdin = old_stdin

    # gen_xray: reserved попадает в конфиг; outbound единственный (fail-closed);
    # remoteDNS внутри WireGuard outbound (settings.remoteDNS, поле Xray);
    # dnsServers (частая опечатка, молча игнорируется Xray) быть не должно;
    # верхнеуровневого "dns" (шёл бы мимо туннеля) быть не должно
    with tempfile.TemporaryDirectory() as td:
        outp = os.path.join(td, "x.json")
        try:
            gen_xray({"out": outp, "private_key": "k",
                      "addresses": "172.16.0.2/32, 2606:4700:110:826f::c933/128",
                      "peer_public_key": "p", "endpoint": "162.159.192.1:2408",
                      "socks_port": "10808", "reserved": "3,17,99"})
            x = json.load(open(outp, encoding="utf-8"))
            bad = []
            ob = x.get("outbounds", [])
            if ob and ob[0].get("settings", {}).get("address") != [
                    "172.16.0.2/32", "2606:4700:110:826f::c933/128"]:
                bad.append("address prefixes not normalized: %r" %
                           ob[0].get("settings", {}).get("address"))
            if len(ob) != 1 or ob[0].get("protocol") != "wireguard":
                bad.append("outbounds=%r" % [o.get("protocol") for o in ob])
            if ob and ob[0].get("settings", {}).get("reserved") != [3, 17, 99]:
                bad.append("reserved=%r" % ob[0].get("settings", {}).get("reserved"))
            if ob and ob[0].get("settings", {}).get("remoteDNS") != ["1.1.1.1"]:
                bad.append("remoteDNS=%r" % ob[0].get("settings", {}).get("remoteDNS"))
            if ob and "dnsServers" in ob[0].get("settings", {}):
                bad.append("settings содержит невалидный ключ dnsServers")
            if "dnsServers" in json.dumps(x):
                bad.append("dnsServers встречается в конфиге целиком")
            if ob and ob[0].get("settings", {}).get("noKernelTun") is not True:
                bad.append("noKernelTun=%r" % ob[0].get("settings", {}).get("noKernelTun"))
            if "dns" in x:
                bad.append("верхнеуровневый dns не должен существовать: %r" % x.get("dns"))
            if bad:
                failed += 1
                print("FAIL  gen_xray(reserved/failclosed/remoteDNS): %s" % "; ".join(bad))
            else:
                passed += 1
        except Exception as e:
            failed += 1
            print("FAIL  gen_xray: %s" % e)

    # fail-closed серверных конфигов: warp/cascade — ровно один socks5 outbound
    with tempfile.TemporaryDirectory() as td:
        empty_users = os.path.join(td, "users")
        os.mkdir(empty_users)
        for route, extra in (("warp", ("--socks5", "127.0.0.1:10808")),
                             ("cascade", ("--socks5", "127.0.0.1:1080"))):
            outp = os.path.join(td, "%s.json" % route)
            try:
                gen_server({"out": outp, "listen_port": "44443",
                            "tls_cert": "c.pem", "tls_key": "k.pem",
                            "users_dir": empty_users, "route": route,
                            "socks5": extra[1]})
                s = json.load(open(outp, encoding="utf-8"))
                ob = s.get("outbounds", [])
                if len(ob) == 1 and ob[0]["type"] == "socks5" \
                        and ob[0]["socks5"]["addr"] == extra[1]:
                    passed += 1
                else:
                    failed += 1
                    print("FAIL  fail-closed %s: outbounds=%r" % (route, ob))
            except Exception as e:
                failed += 1
                print("FAIL  fail-closed %s: %s" % (route, e))
        # direct без socks5: прямого outbound нет вообще
        outp = os.path.join(td, "direct.json")
        try:
            gen_server({"out": outp, "listen_port": "44443", "tls_cert": "c.pem",
                        "tls_key": "k.pem", "users_dir": empty_users, "route": "direct"})
            s = json.load(open(outp, encoding="utf-8"))
            if s.get("outbounds"):
                failed += 1
                print("FAIL  direct не должен иметь outbounds: %r" % s.get("outbounds"))
            else:
                passed += 1
        except Exception as e:
            failed += 1
            print("FAIL  direct config: %s" % e)
    print("Итого: PASS=%d FAIL=%d" % (passed, failed))
    sys.exit(1 if failed else 0)


def main():
    argv = sys.argv[1:]
    if not argv:
        raise SystemExit("нет команды")
    cmd, rest = argv[0], argv[1:]

    def jsval(name):
        # один именованный JSON-аргумент через stdin не нужен: используем флаги
        raise SystemExit("неизвестный аргумент %s" % name)

    if cmd == "parsehy2":
        uri = sys.stdin.read() if not rest else rest[0]
        emit(parse_hy2(uri))
    elif cmd == "parsehy2-summary":
        # безопасная сводка без секретов — для вывода на экран
        uri = sys.stdin.read() if not rest else rest[0]
        p = parse_hy2(uri)
        if p["ok"]:
            emit({"ok": True, "host": p["host"], "port": p["port"],
                  "has_user": p["username"] is not None, "sni": p["sni"],
                  "insecure": p["insecure"], "has_pin": bool(p["pinSHA256"]),
                  "obfs": p["obfs"], "ech": p["ech"],
                  "ech_present": p["ech_present"],
                  "unknown_params": p["unknown_params"]})
        else:
            emit({"ok": False, "error": p["error"]})
    elif cmd == "maskuri":
        uri = sys.stdin.read() if not rest else rest[0]
        print(mask_uri(uri))
    elif cmd == "genserver":
        # пароля socks5 в argv НЕТ и не будет: только socks5_pass_env
        gen_server(spec_from_flags(rest, ("out", "listen_port", "tls_cert", "tls_key",
                                          "masquerade_url", "users_dir", "route",
                                          "socks5", "socks5_user",
                                          "socks5_pass_env")))
    elif cmd == "genclient-from-uri":
        p = gen_client_from_uri(spec_from_flags(rest, ("out", "uri_file", "socks_listen")))
        emit({"ok": True, "host": p["host"], "port": p["port"], "sni": p["sni"]})
    elif cmd == "genclient-from-user":
        gen_client_from_user(spec_from_flags(rest, ("out", "server", "sni",
                                                    "insecure", "pin", "socks_listen")))
    elif cmd == "genxray":
        s = spec_from_flags(rest, ("out", "private_key", "addresses", "peer_public_key",
                                   "endpoint", "socks_port", "mtu", "reserved"))
        # приватный ключ WireGuard можно передать через окружение (не через
        # argv/ps); флаги остаются для тестов
        for k in ("private_key", "peer_public_key"):
            env = os.environ.get("HY2_WG_" + k.upper())
            if env and k not in s:
                s[k] = env
        gen_xray(s)
    elif cmd == "b64reserved":
        b64reserved(rest[0])
    elif cmd == "wgcf-parse":
        wgcf_parse(rest[0])
    elif cmd == "checkjson":
        check_json(rest)
    elif cmd == "selftest":
        selftest()
    elif cmd == "hostport":
        print(hostport(rest[0], rest[1]))
    else:
        raise SystemExit("неизвестная команда: %s" % cmd)


def spec_from_flags(flags, allowed):
    spec, i = {}, 0
    while i < len(flags):
        f = flags[i]
        if not f.startswith("--"):
            raise SystemExit("ожидался флаг --name, получено: %r" % f)
        key = f[2:].replace("-", "_")
        if key not in allowed:
            raise SystemExit("неизвестный флаг: %s" % f)
        if i + 1 >= len(flags):
            raise SystemExit("флаг без значения: %s" % f)
        spec[key] = flags[i + 1]
        i += 2
    for req in ("out",):
        if req not in spec:
            raise SystemExit("нет обязательного флага --out")
    return spec


if __name__ == "__main__":
    main()
HY2PY_EOF
#__HY2PY_END__

PY_FILE="$LIB_DIR/hy2.py"

extract_py(){
  # $1 = файл назначения
  local dst="$1"
  mkdir -p "$(dirname "$dst")"
  awk '
    /^#__HY2PY_BEGIN__$/ {f = 1; next}
    /^#__HY2PY_END__$/   {f = 0; next}
    f {
      # строки «мёртвого» heredoc — не Python-код, в файл не попадают
      if ($0 ~ /^cat <<.HY2PY_EOF. >\/dev\/null$/) next
      if ($0 == "HY2PY_EOF") next
      print
    }
  ' "$SELF_PATH" > "$dst"
  [ -s "$dst" ] || die "не удалось извлечь hy2.py из $SELF_PATH"
  if ! python3 -m py_compile "$dst"; then
    rm -f "$dst"
    die "извлечённый hy2.py не компилируется python3 -m py_compile (ошибки выше)"
  fi
  chmod 755 "$dst"
}

py(){
  # The embedded helper is installed separately. Refresh it whenever this
  # manager script was updated, otherwise commands could keep running stale
  # Python code after a shell-script-only upgrade.
  if [ ! -f "$PY_FILE" ] || [ "$SELF_PATH" -nt "$PY_FILE" ]; then
    extract_py "$PY_FILE"
  fi
  python3 "$PY_FILE" "$@"
}

# ----------------------------------------------------------------------------
#  Состояние
# ----------------------------------------------------------------------------
load_state(){
  PORT_DIRECT="${PORT_DIRECT:-443}"
  PORT_WARP="${PORT_WARP:-4443}"
  PORT_CASCADE="${PORT_CASCADE:-8443}"
  WARP_SOCKS_PORT="${WARP_SOCKS_PORT:-10808}"
  CASCADE_SOCKS_PORT="${CASCADE_SOCKS_PORT:-1080}"
  TLS_MODE="selfsigned"
  SNI="www.bing.com"
  DOMAIN=""
  ACME_EMAIL=""
  SERVER_HOST=""
  WARP_ENABLED="no"
  CASCADE_MODE="none"          # none | hy2 | socks5
  CASCADE_UPSTREAM_MASK=""
  CASCADE_EGRESS_IP=""
  # shellcheck disable=SC1090
  if [ -f "$STATE_FILE" ]; then
    . "$STATE_FILE"
  fi
}

save_state(){
  mkdir -p "$BASE"
  local tmp="$STATE_FILE.tmp.$$"
  {
    printf 'PORT_DIRECT=%q\n'          "$PORT_DIRECT"
    printf 'PORT_WARP=%q\n'            "$PORT_WARP"
    printf 'PORT_CASCADE=%q\n'         "$PORT_CASCADE"
    printf 'WARP_SOCKS_PORT=%q\n'      "$WARP_SOCKS_PORT"
    printf 'CASCADE_SOCKS_PORT=%q\n'   "$CASCADE_SOCKS_PORT"
    printf 'TLS_MODE=%q\n'             "$TLS_MODE"
    printf 'SNI=%q\n'                  "$SNI"
    printf 'DOMAIN=%q\n'               "$DOMAIN"
    printf 'ACME_EMAIL=%q\n'           "$ACME_EMAIL"
    printf 'SERVER_HOST=%q\n'          "$SERVER_HOST"
    printf 'WARP_ENABLED=%q\n'         "$WARP_ENABLED"
    printf 'CASCADE_MODE=%q\n'         "$CASCADE_MODE"
    printf 'CASCADE_UPSTREAM_MASK=%q\n' "$CASCADE_UPSTREAM_MASK"
    printf 'CASCADE_EGRESS_IP=%q\n'    "$CASCADE_EGRESS_IP"
  } > "$tmp"
  mv "$tmp" "$STATE_FILE"
  chmod 600 "$STATE_FILE"
}

# ----------------------------------------------------------------------------
#  Пользователи (файловая БД: $USERS_DIR/<name>/{pass,route,created})
# ----------------------------------------------------------------------------
users_list(){
  [ -d "$USERS_DIR" ] || return 0
  local d
  for d in "$USERS_DIR"/*/; do
    [ -d "$d" ] && basename "$d"
  done
  return 0
}

user_exists(){ [ -d "$USERS_DIR/$1" ]; }
user_pass(){ cat "$USERS_DIR/$1/pass" 2>/dev/null || true; }

user_route(){
  local r=""
  if [ -f "$USERS_DIR/$1/route" ]; then
    r=$(cat "$USERS_DIR/$1/route")
  fi
  [ -n "$r" ] || r=direct
  echo "$r"
}

user_created(){ cat "$USERS_DIR/$1/created" 2>/dev/null || true; }

route_users(){
  local u
  while IFS= read -r u; do
    [ -n "$u" ] || continue
    if [ "$(user_route "$u")" = "$1" ]; then echo "$u"; fi
  done < <(users_list)
  return 0
}

route_count(){ route_users "$1" | wc -l | tr -d '[:space:]'; }

port_for_route(){
  case "$1" in
    direct)  echo "$PORT_DIRECT" ;;
    warp)    echo "$PORT_WARP" ;;
    cascade) echo "$PORT_CASCADE" ;;
    *) return 1 ;;
  esac
}

route_desc(){
  case "$1" in
    direct)  echo "напрямую (IP этого VPS)" ;;
    warp)    echo "через Cloudflare WARP" ;;
    cascade) echo "каскад -> второй сервер" ;;
    *)       echo "$1" ;;
  esac
}

validate_username(){ [[ "$1" =~ ^[A-Za-z0-9_.-]{1,32}$ ]]; }

# ----------------------------------------------------------------------------
#  Сеть
# ----------------------------------------------------------------------------
detect_public_ip(){
  local ip u
  for u in https://api.ipify.org https://ifconfig.me https://icanhazip.com; do
    if ip=$(curl -4 -fsS --max-time 8 "$u" 2>/dev/null) && [ -n "$ip" ]; then
      echo "$ip"
      return 0
    fi
  done
  return 1
}

port_busy_tcp(){
  local p="$1" hex
  if ss -ltnH 2>/dev/null | awk '{print $4}' | grep -q ":$p\$"; then return 0; fi
  # запасной путь, если ss не работает (нет netlink): /proc/net/tcp, ст. LISTEN=0A
  hex=$(printf '%04X' "$p" 2>/dev/null) || return 1
  [ -s /proc/net/tcp ] && awk -v h=":$hex" '$4=="0A" && index($2,h)==length($2)-length(h)+1 {f=1} END{exit f?0:1}' /proc/net/tcp 2>/dev/null
}

port_busy_udp(){
  local p="$1" hex
  if ss -lunH 2>/dev/null | awk '{print $4}' | grep -q ":$p\$"; then return 0; fi
  # запасной путь через /proc/net/udp: любая привязка на порт
  hex=$(printf '%04X' "$p" 2>/dev/null) || return 1
  [ -s /proc/net/udp ] && awk -v h=":$hex" 'index($2,h)==length($2)-length(h)+1 {f=1} END{exit f?0:1}' /proc/net/udp 2>/dev/null
}

tcp_alive(){
  timeout 1 bash -c "</dev/tcp/$1/$2" 2>/dev/null
}

wait_for_tcp(){
  # $1 host, $2 port, $3 попыток (по 0.5с)
  local i
  for ((i = 0; i < $3; i++)); do
    if tcp_alive "$1" "$2"; then return 0; fi
    sleep 0.5
  done
  return 1
}

find_free_tcp_port(){
  local p
  for p in $(seq 18100 18199); do
    if ! port_busy_tcp "$p"; then echo "$p"; return 0; fi
  done
  return 1
}

mask_uri_cli(){
  printf '%s' "$1" | py maskuri
}

# ----------------------------------------------------------------------------
#  systemd-юниты (без секретов внутри)
# ----------------------------------------------------------------------------
write_units(){
  mkdir -p "$LIB_DIR"

  cat > "$LIB_DIR/wait-socks" <<'EOF'
#!/usr/bin/env bash
# Ждёт готовности локального SOCKS5; используется как ExecStartPre/ExecStartPost.
set -euo pipefail
host="${1:?host}"; port="${2:?port}"; tries="${3:-60}"
for ((i = 0; i < tries; i++)); do
  if timeout 1 bash -c "</dev/tcp/${host}/${port}" 2>/dev/null; then
    exit 0
  fi
  sleep 0.5
done
echo "SOCKS5 ${host}:${port} не отвечает после ${tries} попыток" >&2
exit 1
EOF
  chmod 755 "$LIB_DIR/wait-socks"

  cat > "$LIB_DIR/restart-if-enabled" <<'EOF'
#!/usr/bin/env bash
# Перезапускает службу, только если она включена (enabled). Нужен, чтобы
# после восстановления xray-warp/hy2-upstream автоматически возвращались
# зависимые hy2-warp/hy2-cascade, но никогда не поднимались, если отключены.
set -euo pipefail
svc="${1:?service}"
if systemctl is-enabled "$svc" >/dev/null 2>&1; then
  systemctl restart "$svc"
fi
EOF
  chmod 755 "$LIB_DIR/restart-if-enabled"

  local harden='LimitNOFILE=1048576
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths='"${BASE}"''

  cat > "$UNIT_DIR/hy2-direct.service" <<EOF
[Unit]
Description=Hysteria 2 server (route: direct)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${HY_USER}
Group=${HY_USER}
ExecStart=${HY_BIN} server -c ${BASE}/direct.json
Restart=on-failure
RestartSec=3
${harden}
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

  cat > "$UNIT_DIR/xray-warp.service" <<EOF
[Unit]
Description=Xray WireGuard tunnel to Cloudflare WARP (SOCKS5 127.0.0.1:${WARP_SOCKS_PORT})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${HY_USER}
Group=${HY_USER}
ExecStart=${XRAY_BIN} run -c ${WARP_DIR}/xray-config.json
ExecStartPost=+${LIB_DIR}/wait-socks 127.0.0.1 ${WARP_SOCKS_PORT} 60
ExecStartPost=+${LIB_DIR}/restart-if-enabled hy2-warp.service
Restart=on-failure
RestartSec=3
${harden}

[Install]
WantedBy=multi-user.target
EOF

  cat > "$UNIT_DIR/hy2-warp.service" <<EOF
[Unit]
Description=Hysteria 2 server (route: warp via WARP)
After=network-online.target xray-warp.service
Wants=network-online.target
Requires=xray-warp.service
BindsTo=xray-warp.service

[Service]
Type=simple
User=${HY_USER}
Group=${HY_USER}
ExecStart=${HY_BIN} server -c ${BASE}/warp.json
Restart=on-failure
RestartSec=3
${harden}
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

  cat > "$UNIT_DIR/hy2-upstream.service" <<EOF
[Unit]
Description=Hysteria 2 client to upstream cascade server (SOCKS5 127.0.0.1:${CASCADE_SOCKS_PORT})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${HY_USER}
Group=${HY_USER}
ExecStart=${HY_BIN} client -c ${CASCADE_DIR}/upstream.json
ExecStartPost=+${LIB_DIR}/wait-socks 127.0.0.1 ${CASCADE_SOCKS_PORT} 60
ExecStartPost=+${LIB_DIR}/restart-if-enabled hy2-cascade.service
Restart=on-failure
RestartSec=3
${harden}

[Install]
WantedBy=multi-user.target
EOF

  cat > "$UNIT_DIR/hy2-cascade.service" <<EOF
[Unit]
Description=Hysteria 2 server (route: cascade)
After=network-online.target hy2-upstream.service
Wants=network-online.target
Requires=hy2-upstream.service
BindsTo=hy2-upstream.service

[Service]
Type=simple
User=${HY_USER}
Group=${HY_USER}
ExecStartPre=+${LIB_DIR}/wait-socks 127.0.0.1 ${CASCADE_SOCKS_PORT} 120
ExecStart=${HY_BIN} server -c ${BASE}/cascade.json
Restart=on-failure
RestartSec=3
${harden}
AmbientCapabilities=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF

  # daemon-reload только на живом systemd (в песочнице/WSL без systemd юниты
  # просто записываются файлами)
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
  else
    info "(systemd не активен — daemon-reload пропущен)"
  fi
}

# ----------------------------------------------------------------------------
#  TLS
# ----------------------------------------------------------------------------
TLS_CERT="$TLS_DIR/cert.pem"
TLS_KEY="$TLS_DIR/key.pem"

gen_selfsigned(){
  local sni="$1"
  mkdir -p "$TLS_DIR"
  info "Генерирую самоподписанный сертификат (CN=$sni)..."
  local tmp_cert tmp_key
  tmp_cert=$(mktemp) ; tmp_key=$(mktemp)
  if ! openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
      -keyout "$tmp_key" -out "$tmp_cert" -days 3650 \
      -subj "/CN=$sni" -addext "subjectAltName=DNS:$sni" >/dev/null 2>&1; then
    rm -f "$tmp_cert" "$tmp_key"
    err "openssl не смог создать сертификат"
    return 1
  fi
  cat "$tmp_cert" > "$TLS_DIR/cert.pem.new"
  cat "$tmp_key"  > "$TLS_DIR/key.pem.new"
  rm -f "$tmp_cert" "$tmp_key"
  chown root:"$HY_USER" "$TLS_DIR/cert.pem.new" "$TLS_DIR/key.pem.new"
  chmod 644 "$TLS_DIR/cert.pem.new"
  chmod 640 "$TLS_DIR/key.pem.new"
  mv "$TLS_DIR/cert.pem.new" "$TLS_CERT"
  mv "$TLS_DIR/key.pem.new"  "$TLS_KEY"
  ok "Сертификат: $TLS_CERT (отпечаток будет добавлен в ссылки как pinSHA256)"
}

cert_pin_b64(){
  # base64 от SHA256 сертификата — формат hysteria2 pinSHA256
  openssl x509 -in "$TLS_CERT" -outform DER 2>/dev/null \
    | openssl dgst -sha256 -binary 2>/dev/null \
    | base64 -w0
}

install_certs_from_le(){
  # $1 = lineage (/etc/letsencrypt/live/<domain>)
  local lineage="$1"
  [ -f "$lineage/fullchain.pem" ] && [ -f "$lineage/privkey.pem" ] \
    || { err "В $lineage нет fullchain.pem/privkey.pem"; return 1; }
  mkdir -p "$TLS_DIR"
  cp "$lineage/fullchain.pem" "$TLS_DIR/cert.pem.new"
  cp "$lineage/privkey.pem"   "$TLS_DIR/key.pem.new"
  chown root:"$HY_USER" "$TLS_DIR/cert.pem.new" "$TLS_DIR/key.pem.new"
  chmod 644 "$TLS_DIR/cert.pem.new"
  chmod 640 "$TLS_DIR/key.pem.new"
  mv "$TLS_DIR/cert.pem.new" "$TLS_CERT"
  mv "$TLS_DIR/key.pem.new"  "$TLS_KEY"
  ok "Сертификаты Let's Encrypt установлены в $TLS_DIR"
}

write_le_deploy_hook(){
  local hook=/etc/letsencrypt/renewal-hooks/deploy/hy2-manager.sh
  [ -d /etc/letsencrypt ] || return 0
  mkdir -p "$(dirname "$hook")"
  cat > "$hook" <<EOF
#!/usr/bin/env bash
# Вызывается certbot'ом после успешного продления. Копирует сертификат
# всем трём экземплярам Hysteria и перезапускает только активные.
set -euo pipefail
lineage="\${RENEWED_LINEAGE:?}"
cp "\$lineage/fullchain.pem" ${TLS_DIR}/cert.pem.new
cp "\$lineage/privkey.pem"   ${TLS_DIR}/key.pem.new
chown root:${HY_USER} ${TLS_DIR}/cert.pem.new ${TLS_DIR}/key.pem.new
chmod 644 ${TLS_DIR}/cert.pem.new
chmod 640 ${TLS_DIR}/key.pem.new
mv ${TLS_DIR}/cert.pem.new ${TLS_DIR}/cert.pem
mv ${TLS_DIR}/key.pem.new  ${TLS_DIR}/key.pem
/usr/bin/systemctl try-restart hy2-direct.service hy2-warp.service hy2-cascade.service
EOF
  chmod 755 "$hook"
  ok "Deploy-hook продления: $hook"
}


# ----------------------------------------------------------------------------
#  Генерация и применение конфигов (атомарно, с проверкой и откатом)
# ----------------------------------------------------------------------------
cfg_path_for_route(){
  case "$1" in
    direct)  echo "$BASE/direct.json" ;;
    warp)    echo "$BASE/warp.json" ;;
    cascade) echo "$BASE/cascade.json" ;;
    *) return 1 ;;
  esac
}

regen_server_config(){
  # $1 = маршрут. Генерирует конфиг сервера (пользователи читаются python'ом
  # напрямую из файлов, пароли не попадают в argv).
  local route="$1" cfg
  cfg=$(cfg_path_for_route "$route") || return 1
  local args=(--out "$cfg" --listen_port "$(port_for_route "$route")"
              --tls_cert "$TLS_CERT" --tls_key "$TLS_KEY"
              --masquerade_url "$MASQUERADE_URL"
              --users_dir "$USERS_DIR" --route "$route")
  case "$route" in
    warp)
      args+=(--socks5 "127.0.0.1:$WARP_SOCKS_PORT")
      ;;
    cascade)
      case "$CASCADE_MODE" in
        hy2)
          args+=(--socks5 "127.0.0.1:$CASCADE_SOCKS_PORT")
          ;;
        socks5)
          args+=(--socks5 "$CASCADE_SOCKS_ADDR")
          if [ -n "${CASCADE_SOCKS_USER:-}" ]; then
            args+=(--socks5_user "$CASCADE_SOCKS_USER")
          fi
          if [ -f "$CASCADE_DIR/socks5.pass" ]; then
            # пароль внешнего SOCKS5 — через окружение, не через argv
            CASCADE_SOCKS_PASS_FILE="$CASCADE_DIR/socks5.pass"
            CASCADE_SOCKS_PASS=$(cat "$CASCADE_SOCKS_PASS_FILE")
            args+=(--socks5_pass_env HY2_SOCKS5_PASS)
          fi
          ;;
        *) err "Каскад не настроен — маршрут cascade не может быть собран"; return 1 ;;
      esac
      ;;
  esac
  local genrc=0
  if [ -n "${CASCADE_SOCKS_PASS:-}" ]; then
    export HY2_SOCKS5_PASS="$CASCADE_SOCKS_PASS"
    py genserver "${args[@]}" || genrc=$?
    unset HY2_SOCKS5_PASS
    unset CASCADE_SOCKS_PASS
  else
    py genserver "${args[@]}" || genrc=$?
  fi
  if [ "$genrc" -ne 0 ]; then
    return "$genrc"
  fi
  chown root:"$HY_USER" "$cfg"
  chmod 640 "$cfg"
}

backup_cfg(){
  local cfg="$1"
  [ -f "$cfg" ] && cp -a "$cfg" "$cfg.bak"
  return 0
}

restore_cfg(){
  local cfg="$1"
  if [ -f "$cfg.bak" ]; then
    cp -a "$cfg.bak" "$cfg"
    return 0
  fi
  return 1
}

restart_validated(){
  # $1 = служба, $2 = конфиг. Проверяет JSON до перезапуска; при неудачном
  # старте откатывает предыдущий конфиг и перезапускает ещё раз.
  local svc="$1" cfg="$2"
  if ! py checkjson "$cfg" >/dev/null; then
    err "Конфиг $cfg невалиден — откатываю"
    if restore_cfg "$cfg"; then py checkjson "$cfg" >/dev/null || true; fi
    return 1
  fi
  if ! systemctl restart "$svc"; then
    err "$svc: systemctl restart завершился ошибкой"
    journalctl -u "$svc" -n 10 --no-pager 2>/dev/null | sed 's/^/    /' || true
    return 1
  fi
  sleep 1
  if ! systemctl is-active --quiet "$svc"; then
    err "$svc не активен после перезапуска — откатываю конфиг"
    journalctl -u "$svc" -n 15 --no-pager 2>/dev/null | sed 's/^/    /' || true
    if restore_cfg "$cfg"; then
      if systemctl restart "$svc" 2>/dev/null; then
        warn "Откат выполнен, $svc перезапущен на предыдущем конфиге"
      else
        err "Откат выполнен, но $svc не перезапустился — проверь journalctl -u $svc"
      fi
    fi
    return 1
  fi
  return 0
}

route_active_ok(){
  # может ли маршрут работать прямо сейчас
  case "$1" in
    warp)    [ "$WARP_ENABLED" = "yes" ] ;;
    cascade) [ "$CASCADE_MODE" != "none" ] ;;
    *)       return 0 ;;
  esac
}

sync_route(){
  # $1 = маршрут. Запускает экземпляр только если есть пользователи и
  # маршрут настроен; иначе останавливает (fail-closed: без пользователей
  # порт не слушается вовсе).
  local route="$1" cfg n
  cfg=$(cfg_path_for_route "$route") || return 1
  local svc="hy2-$route"
  n=$(route_count "$route")
  if [ "$n" -eq 0 ] || ! route_active_ok "$route"; then
    if systemctl cat "$svc" >/dev/null 2>&1; then
      systemctl disable --now "$svc" >/dev/null 2>&1 || true
    fi
    return 0
  fi
  backup_cfg "$cfg"
  if ! regen_server_config "$route"; then
    err "Не удалось сгенерировать конфиг для $route"
    restore_cfg "$cfg" || true
    return 1
  fi
  systemctl enable "$svc" >/dev/null 2>&1
  if ! restart_validated "$svc" "$cfg"; then
    err "Маршрут $route НЕ работает (см. логи выше)"
    return 1
  fi
  ok "hy2-$route: запущен, UDP $(port_for_route "$route"), пользователей: $n"
}

sync_all(){
  write_units
  # direct — обязательный маршрут: его падение не должно скрываться
  local rc=0
  sync_route direct || rc=1
  # warp/cascade опциональны (заводятся из меню 7/8)
  sync_route warp || true
  sync_route cascade || true
  return "$rc"
}

# ----------------------------------------------------------------------------
#  Скачивание бинарников: зафиксированный тег + sha256 из GitHub API
# ----------------------------------------------------------------------------
gh_download(){
  # $1 owner, $2 repo, $3 tag, $4 regex имени ассета, $5 файл назначения
  local owner="$1" repo="$2" tag="$3" pattern="$4" out="$5"
  local api="https://api.github.com/repos/$owner/$repo/releases/tags/$tag"
  local meta asset_name digest tag_enc url got
  info "GitHub API: $owner/$repo @ $tag"
  if ! meta=$(curl -fsSL --max-time 30 -H "Accept: application/vnd.github+json" "$api"); then
    err "GitHub API недоступен: $api (проверь сеть; лимит запросов восстанавливается со временем)"
    return 1
  fi
  read -r asset_name digest < <(printf '%s' "$meta" | python3 -c '
import json, re, sys
meta = json.load(sys.stdin)
pat = re.compile(sys.argv[1])
for a in meta.get("assets", []):
    if pat.search(a.get("name", "")):
        print(a["name"], (a.get("digest") or "").replace("sha256:", ""))
        break
' "$pattern") || true
  if [ -z "${asset_name:-}" ] || [ -z "${digest:-}" ]; then
    err "Не удалось определить ассет или контрольную сумму для $owner/$repo@$tag."
    err "Установка без проверки суммы запрещена (можно переопределить версию через HY2_*_VERSION)."
    return 1
  fi
  tag_enc=$(python3 -c 'import urllib.parse,sys; print(urllib.parse.quote(sys.argv[1], safe=""))' "$tag")
  url="https://github.com/$owner/$repo/releases/download/$tag_enc/$asset_name"
  info "Скачиваю $asset_name ..."
  if ! curl -fL --max-time 300 -o "$out.dl" "$url"; then
    err "Не удалось скачать $url"
    rm -f "$out.dl"
    return 1
  fi
  got=$(sha256sum "$out.dl" | awk '{print $1}')
  if [ "$got" != "$digest" ]; then
    err "Контрольная сумма НЕ совпала для $asset_name:"
    err "  ожидалось: $digest"
    err "  получено : $got"
    rm -f "$out.dl"
    return 1
  fi
  mv "$out.dl" "$out"
  chmod 755 "$out"
  ok "$asset_name: sha256 OK ($digest)"
}

install_hysteria_bin(){
  # $1 = путь назначения (по умолчанию $HY_BIN), $2 = force (пропустить "уже есть")
  local dst="${1:-$HY_BIN}" force="${2:-}"
  if [ -z "$force" ] && [ "$dst" = "$HY_BIN" ] && [ -x "$dst" ]; then return 0; fi
  gh_download apernet hysteria "$VER_HYSTERIA" '^hysteria-linux-amd64$' "$dst"
}

install_xray_bin(){
  local dst="${1:-$XRAY_BIN}" force="${2:-}"
  if [ -z "$force" ] && [ "$dst" = "$XRAY_BIN" ] && [ -x "$dst" ]; then return 0; fi
  local zip
  zip=$(mktemp --suffix=.zip)
  if ! gh_download XTLS Xray-core "$VER_XRAY" '^Xray-linux-64\.zip$' "$zip"; then
    rm -f "$zip"; return 1
  fi
  if ! unzip -o -j "$zip" xray -d "$(dirname "$dst")" >/dev/null; then
    rm -f "$zip"; err "Не удалось распаковать xray из архива"; return 1
  fi
  rm -f "$zip"
  chmod 755 "$dst"
}

install_wgcf_bin(){
  local dst="${1:-$WGCF_BIN}" force="${2:-}"
  if [ -z "$force" ] && [ "$dst" = "$WGCF_BIN" ] && [ -x "$dst" ]; then return 0; fi
  gh_download ViRb3 wgcf "$VER_WGCF" '^wgcf_.*linux_amd64$' "$dst"
}

# wgcf v2.3.1 hardcodes api.cloudflareclient.com in cloudflare.ApiUrl.
# Build the same pinned upstream source with that single hostname changed:
# api.devices.cloudflare.com serves the same WARP v0a5641 API and is reachable
# from networks where the legacy hostname's TLS SNI is filtered.
install_wgcf_api_compat(){
  if [ -x "$WGCF_API_BIN" ] \
     && [ "$(cat "$WGCF_API_MARKER" 2>/dev/null || true)" = "$WGCF_SOURCE_COMMIT" ]; then
    return 0
  fi

  info "Собираю wgcf с доступным API-хостом Cloudflare ($WGCF_API_HOST)..."
  if ! (
    set -Eeuo pipefail
    local build_dir go_archive source_archive go_root src_dir go_bin
    build_dir=$(mktemp -d "${TMPDIR:-/tmp}/hy2-wgcf-api.XXXXXX")
    trap 'rm -rf "$build_dir"' EXIT

    case "$(uname -m)" in
      x86_64|amd64) ;;
      *) echo "Сборка совместима только с Linux x86_64" >&2; exit 1 ;;
    esac

    go_archive="go${GO_TOOLCHAIN_VERSION}.linux-amd64.tar.gz"
    source_archive="wgcf-${WGCF_SOURCE_COMMIT}.tar.gz"
    curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
      --retry 2 --retry-delay 2 \
      --output "$build_dir/$go_archive" "https://go.dev/dl/$go_archive"
    printf '%s  %s\n' "$GO_TOOLCHAIN_SHA256" "$build_dir/$go_archive" | sha256sum --check -

    mkdir "$build_dir/go-root"
    tar -xzf "$build_dir/$go_archive" -C "$build_dir/go-root"
    go_root="$build_dir/go-root/go"
    go_bin="$go_root/bin/go"

    # GitHub archive hosts can be reset by some VPS networks. Try the API
    # tarball endpoint first, then codeload, then the classic archive URL.
    # A failed curl must stop this attempt explicitly: this subshell is called
    # from an if-condition, where Bash may suppress errexit.
    local source_ok=0 source_url tree_json source_list rel
    for source_url in \
      "https://api.github.com/repos/ViRb3/wgcf/tarball/$WGCF_SOURCE_COMMIT" \
      "https://codeload.github.com/ViRb3/wgcf/tar.gz/$WGCF_SOURCE_COMMIT" \
      "https://github.com/ViRb3/wgcf/archive/$WGCF_SOURCE_COMMIT.tar.gz"; do
      rm -f "$build_dir/$source_archive"
      if curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
          --connect-timeout 15 --max-time 180 --retry 2 --retry-all-errors --retry-delay 2 \
          --output "$build_dir/$source_archive" "$source_url" \
          && tar -tzf "$build_dir/$source_archive" >/dev/null 2>&1; then
        source_ok=1
        break
      fi
      warn "Не удалось получить архив wgcf: $source_url"
    done

    if [ "$source_ok" -eq 1 ]; then
      mkdir "$build_dir/src"
      tar -xzf "$build_dir/$source_archive" -C "$build_dir/src" || {
        echo "Не удалось распаковать архив исходников wgcf" >&2
        exit 1
      }
      src_dir=$(find "$build_dir/src" -mindepth 1 -type f -name go.mod -printf '%h\n' -quit)
    else
      # Last-resort path: the raw.githubusercontent.com host is also used to
      # fetch this manager. Reconstruct the pinned Go source tree from raw files.
      info "Архивы GitHub недоступны; загружаю исходники по raw.githubusercontent.com..."
      src_dir="$build_dir/src/wgcf"
      tree_json="$build_dir/wgcf-tree.json"
      source_list="$build_dir/wgcf-source-files.txt"
      mkdir -p "$src_dir"
      if ! curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
          --connect-timeout 15 --max-time 60 --retry 2 --retry-all-errors --retry-delay 2 \
          --output "$tree_json" \
          "https://api.github.com/repos/ViRb3/wgcf/git/trees/$WGCF_SOURCE_COMMIT?recursive=1"; then
        echo "Не удалось получить список файлов wgcf через GitHub API" >&2
        exit 1
      fi
      if ! python3 - "$tree_json" "$source_list" <<'PY'
import json, pathlib, sys
data = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if data.get("sha") != "de6bba7147dc965a1b8e4de113a709750697ccea":
    raise SystemExit("GitHub вернул дерево не того commit wgcf")
paths = sorted(
    item["path"] for item in data.get("tree", [])
    if item.get("type") == "blob"
    and (item["path"].endswith(".go") or item["path"] in ("go.mod", "go.sum"))
)
if "cloudflare/api.go" not in paths or "go.mod" not in paths or "go.sum" not in paths:
    raise SystemExit("В дереве wgcf отсутствуют обязательные исходники")
pathlib.Path(sys.argv[2]).write_text("\n".join(paths) + "\n", encoding="utf-8")
PY
      then
        echo "Не удалось разобрать дерево исходников wgcf" >&2
        exit 1
      fi
      while IFS= read -r rel; do
        [ -n "$rel" ] || continue
        mkdir -p "$src_dir/$(dirname "$rel")"
        if ! curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
            --connect-timeout 15 --max-time 60 --retry 2 --retry-all-errors --retry-delay 1 \
            --output "$src_dir/$rel" \
            "https://raw.githubusercontent.com/ViRb3/wgcf/$WGCF_SOURCE_COMMIT/$rel"; then
          echo "Не удалось скачать исходник wgcf: $rel" >&2
          exit 1
        fi
      done < "$source_list"
    fi
    [ -n "$src_dir" ] && [ -f "$src_dir/go.mod" ] && [ -f "$src_dir/cloudflare/api.go" ] \
      || { echo "Не найден полный каталог исходников wgcf" >&2; exit 1; }

    python3 - "$src_dir/cloudflare/api.go" "$WGCF_API_HOST" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
host = sys.argv[2]
src = path.read_text(encoding="utf-8")
old = 'ApiUrl                  = "https://api.cloudflareclient.com"'
new = 'ApiUrl                  = "https://' + host + '"'
if src.count(old) != 1:
    raise SystemExit("Не найден единственный ожидаемый ApiUrl в wgcf/cloudflare/api.go")
path.write_text(src.replace(old, new, 1), encoding="utf-8")
PY

    mkdir -p "$build_dir/gomodcache" "$build_dir/gocache"
    (
      cd "$src_dir"
      export GOTOOLCHAIN=local GOMAXPROCS=1 GOGC=30 GOMEMLIMIT=420MiB
      export GOFLAGS="-p=1" GOPROXY="https://proxy.golang.org,direct"
      export GOMODCACHE="$build_dir/gomodcache" GOCACHE="$build_dir/gocache"
      "$go_bin" build -trimpath -ldflags="-s -w" -o "$build_dir/wgcf-api-devices" .
    )

    python3 - "$build_dir/wgcf-api-devices" "$WGCF_API_HOST" <<'PY'
import pathlib, sys
data = pathlib.Path(sys.argv[1]).read_bytes()
host = sys.argv[2].encode()
if host not in data:
    raise SystemExit("Собранный wgcf не содержит альтернативный API-хост")
PY
    "$build_dir/wgcf-api-devices" --help >/dev/null
    install -d -m 755 "$(dirname "$WGCF_API_BIN")"
    install -m 755 "$build_dir/wgcf-api-devices" "${WGCF_API_BIN}.new.$$"
    mv -f "${WGCF_API_BIN}.new.$$" "$WGCF_API_BIN"
    printf '%s\n' "$WGCF_SOURCE_COMMIT" > "${WGCF_API_MARKER}.new.$$"
    chmod 644 "${WGCF_API_MARKER}.new.$$"
    mv -f "${WGCF_API_MARKER}.new.$$" "$WGCF_API_MARKER"
  ); then
    err "Не удалось собрать совместимый wgcf. Оригинальный бинарник не изменён."
    return 1
  fi
  ok "wgcf собран; API: https://$WGCF_API_HOST"
}

# ----------------------------------------------------------------------------
#  WARP: wgcf-регистрация + Xray WireGuard -> локальный SOCKS5 (fail-closed)
# ----------------------------------------------------------------------------
warp_bins_ok(){ [ -x "$WGCF_BIN" ] && [ -x "$XRAY_BIN" ]; }

warp_registered(){ [ -f "$WARP_DIR/wgcf-account.toml" ] && [ -f "$WARP_DIR/wgcf-profile.conf" ]; }

warp_socks_alive(){ tcp_alive 127.0.0.1 "$WARP_SOCKS_PORT"; }

trace_via_socks(){
  # $1 = порт локального SOCKS5; печатает ответ cloudflare trace или пусто
  curl -4 -fsS --max-time 20 --socks5-hostname "127.0.0.1:$1" \
    https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null || true
}

trace_field(){
  printf '%s' "$1" | grep -E "^$2=" | head -n1 | cut -d= -f2 || true
}

warp_fetch_reserved(){
  # Достаёт client_id из Cloudflare API и печатает reserved-байты "1,2,3".
  # Без reserved Cloudflare часто отбрасывает пакеты WARP-туннеля.
  local acc="$WARP_DIR/wgcf-account.toml" dev tok out cid
  [ -f "$acc" ] || { err "Нет $acc — сначала регистрация wgcf"; return 1; }
  # wgcf writes valid TOML strings using single quotes. Parse TOML instead
  # of assuming a particular quote style; never print or pass the token in argv.
  local account_fields
  account_fields=$(python3 - "$acc" <<'PY'
import sys, tomllib
with open(sys.argv[1], "rb") as f:
    data = tomllib.load(f)
print(data.get("device_id", ""))
print(data.get("access_token", ""))
PY
  ) || { err "Не удалось прочитать wgcf-account.toml"; return 1; }
  dev=$(printf '%s\n' "$account_fields" | sed -n '1p')
  tok=$(printf '%s\n' "$account_fields" | sed -n '2p')
  unset account_fields
  [ -n "$dev" ] && [ -n "$tok" ] || { err "wgcf-account.toml не содержит device_id/access_token"; return 1; }
  # токен доступа — в заголовочном файле с правами 600, НЕ в argv
  # (argv виден всем через ps)
  local hf
  hf=$(mktemp)
  printf 'Authorization: Bearer %s\n' "$tok" > "$hf"
  chmod 600 "$hf"
  if ! out=$(curl -fsS --max-time 20 \
      -H "@$hf" \
      -H 'User-Agent: 1.1.1.1/6.38.9-5641 (Android 16.0.0)' \
      -H 'CF-Client-Version: a-6.38.9-5641' \
      "https://$WGCF_API_HOST/v0a5641/reg/$dev"); then
    rm -f "$hf"
    err "Cloudflare API (GET /v0a5641/reg) недоступен — reserved не получен"
    return 1
  fi
  rm -f "$hf"
  cid=$(printf '%s' "$out" | python3 -c '
import json, sys
try:
    print(json.load(sys.stdin).get("config", {}).get("client_id", "") or "")
except Exception:
    print("")')
  [ -n "$cid" ] || { err "В ответе Cloudflare нет config.client_id"; return 1; }
  # client_id -> 3 reserved-байта (проверка длины внутри hy2.py)
  py b64reserved "$cid" | python3 -c 'import json,sys; print(",".join(map(str, json.load(sys.stdin)["reserved"])))'
}

warp_apply_profile(){
  # Разбирает wgcf-профиль, резолвит endpoint в IPv4, пишет xray-config.json
  local parsed tmp
  tmp=$(mktemp)
  if ! py wgcf-parse "$WARP_DIR/wgcf-profile.conf" > "$tmp"; then
    rm -f "$tmp"; err "Не удалось разобрать wgcf-профиль"; return 1
  fi
  # Address values contain a comma followed by a space. Use TAB separators;
  # plain shell whitespace splitting shifts the endpoint into the address field.
  IFS=$'\t' read -r w_priv w_peers w_addr w_ep < <(python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
print("%s\t%s\t%s\t%s" % (
    d["private_key"], d["peer_public_key"],
    ",".join(d["addresses"]), d["endpoint_ipv4"]))
' "$tmp")
  rm -f "$tmp"
  if [ -z "$w_ep" ] || [ "$w_ep" = "None" ]; then
    err "Endpoint WARP не резолвится в IPv4 — сервер без IPv4-маршрутизации?"
    return 1
  fi
  info "WARP endpoint (IPv4): $w_ep"
  local reserved
  if ! reserved=$(warp_fetch_reserved); then
    err "Не получены reserved-байты (client_id) — туннель может не работать, отменяю"
    return 1
  fi
  info "WARP reserved: $reserved"
  if ! HY2_WG_PRIVATE_KEY="$w_priv" HY2_WG_PEER_PUBLIC_KEY="$w_peers" \
      py genxray --out "$WARP_DIR/xray-config.json" \
      --addresses "$w_addr" --endpoint "$w_ep" \
      --socks_port "$WARP_SOCKS_PORT" --mtu 1280 \
      --reserved "$reserved"; then
    err "Не удалось сгенерировать xray-config.json"
    return 1
  fi
  chown root:"$HY_USER" "$WARP_DIR/xray-config.json"
  chmod 640 "$WARP_DIR/xray-config.json"
  # сам профиль и аккаунт — только root
  chmod 600 "$WARP_DIR/wgcf-account.toml" "$WARP_DIR/wgcf-profile.conf"
}

warp_start_tunnel(){
  systemctl enable xray-warp >/dev/null 2>&1
  systemctl restart xray-warp
  if ! wait_for_tcp 127.0.0.1 "$WARP_SOCKS_PORT" 60; then
    err "SOCKS5 127.0.0.1:$WARP_SOCKS_PORT не поднялся (journalctl -u xray-warp)"
    journalctl -u xray-warp -n 15 --no-pager 2>/dev/null | sed 's/^/    /' || true
    return 1
  fi
  return 0
}

warp_trace_verify(){
  # настоящая проверка: trace через локальный SOCKS5
  local trace w ip vps
  trace=$(trace_via_socks "$WARP_SOCKS_PORT")
  if [ -z "$trace" ]; then
    err "Проверка не прошла: https://www.cloudflare.com/cdn-cgi/trace через SOCKS5 не ответил"
    return 1
  fi
  w=$(trace_field "$trace" warp)
  ip=$(trace_field "$trace" ip)
  vps=$(detect_public_ip || true)
  if [ -z "$vps" ]; then
    err "Публичный IP VPS не определён — проверить, что трафик пошёл через WARP, нельзя (fail-closed)"
    return 1
  fi
  info "trace через WARP: warp=$w ip=$ip loc=$(trace_field "$trace" loc) (IP VPS: $vps)"
  if [ -z "$ip" ]; then
    err "В trace нет внешнего IP — проверка не состоялась"
    return 1
  fi
  if [ "$w" != "on" ]; then
    err "warp=$w — туннель не активен"
    return 1
  fi
  if [ "$ip" = "$vps" ]; then
    err "Внешний IP через WARP совпадает с IP VPS — трафик идёт МИМО WARP"
    return 1
  fi
  ok "WARP работает: warp=on, egress IP ($ip) отличается от IP VPS ($vps)"
  return 0
}

warp_setup(){
  # Полный цикл: бинарники -> регистрация (или пере-) -> профиль -> xray -> проверка
  local force="${1:-}"
  mkdir -p "$WARP_DIR"
  if ! warp_bins_ok; then
    install_wgcf_bin || return 1
    install_xray_bin || return 1
  fi
  # Use a locally built wgcf with the reachable Cloudflare API hostname.
  install_wgcf_api_compat || return 1
  if [ "$force" = "force" ] && warp_registered; then
    rm -f "$WARP_DIR/wgcf-account.toml" "$WARP_DIR/wgcf-profile.conf"
    warn "Предыдущая регистрация удалена"
  fi
  if ! warp_registered; then
    info "Регистрирую устройство в Cloudflare WARP (wgcf через $WGCF_API_HOST)..."
    # --config задаёт файл аккаунта; у register нет флага -p.
    if ! "$WGCF_API_BIN" --config "$WARP_DIR/wgcf-account.toml" register --accept-tos; then
      err "wgcf register не прошёл (Cloudflare мог отклонить регистрацию — попробуй позже)"
      return 1
    fi
  else
    info "Использую существующую регистрацию wgcf"
  fi
  if ! "$WGCF_API_BIN" --config "$WARP_DIR/wgcf-account.toml" generate -p "$WARP_DIR/wgcf-profile.conf"; then
    err "wgcf generate не прошёл"
    return 1
  fi
  chmod 600 "$WARP_DIR/wgcf-account.toml" "$WARP_DIR/wgcf-profile.conf"
  warp_apply_profile || return 1
  if ! warp_start_tunnel; then
    WARP_ENABLED="no"; save_state
    sync_route warp || true
    return 1
  fi
  if ! warp_trace_verify; then
    WARP_ENABLED="no"; save_state
    sync_route warp || true
    warn "Туннель поднялся, но проверку не прошёл — маршрут warp ОСТАНОВЛЕН (fail-closed)"
    return 1
  fi
  WARP_ENABLED="yes"
  save_state
  # если есть пользователи warp, маршрут обязан реально запуститься:
  # ошибка sync_route — это ошибка всей операции, а не «успех с оговоркой»
  if ! sync_route warp; then
    err "Туннель WARP работает, но экземпляр hy2-warp НЕ запустился — операция НЕ успешна"
    return 1
  fi
  ok "WARP включён (SOCKS5 127.0.0.1:$WARP_SOCKS_PORT, egress через Cloudflare)"
}

warp_disable(){
  systemctl disable --now hy2-warp >/dev/null 2>&1 || true
  systemctl disable --now xray-warp >/dev/null 2>&1 || true
  WARP_ENABLED="no"
  save_state
  warn "WARP выключен. Маршрут warp остановлен — пользователи warp НЕ имеют выхода (fail-closed), прямого выхода у них нет."
}

warp_status(){
  line
  echo -e "  ${B}СТАТУС WARP (wgcf + Xray WireGuard)${R}"
  line
  echo "  Бинарники   : wgcf=$([ -x "$WGCF_BIN" ] && echo ok || echo нет)  xray=$([ -x "$XRAY_BIN" ] && echo ok || echo нет)"
  echo "  API         : https://$WGCF_API_HOST"
  echo "  Регистрация : $(warp_registered && echo 'есть (wgcf-profile.conf)' || echo 'нет')"
  local st
  st=$(systemctl is-active xray-warp 2>/dev/null || true)
  echo "  xray-warp   : ${st:-unknown}   (SOCKS5 127.0.0.1:$WARP_SOCKS_PORT)"
  st=$(systemctl is-active hy2-warp 2>/dev/null || true)
  echo "  hy2-warp    : ${st:-unknown}   (UDP $PORT_WARP, пользователей: $(route_count warp))"
  echo "  Флаг        : WARP_ENABLED=$WARP_ENABLED"
  if warp_socks_alive && [ "$WARP_ENABLED" = "yes" ]; then
    warp_trace_verify || true
  else
    warn "Локальный SOCKS5 не отвечает или WARP выключен — маршрут warp не работает"
  fi
  line
}

# ----------------------------------------------------------------------------
#  Каскад: upstream hysteria2 по одной ссылке (основной режим) или внешний SOCKS5
# ----------------------------------------------------------------------------
cascade_configured(){ [ "$CASCADE_MODE" != "none" ]; }

cascade_setup_hy2(){
  local url summary ans
  echo "  Вставь ссылку второго сервера (hysteria2:// или hy2://)."
  echo "  Пример: hysteria2://PASSWORD@second-server.example.com:443/?sni=second-server.example.com"
  read -r -p "  > " url || return 1
  [ -z "$url" ] && { warn "Отмена"; return 1; }

  summary=$(printf '%s' "$url" | py parsehy2-summary) || summary=""
  if [ -z "$summary" ]; then
    err "Не удалось разобрать ссылку"
    return 1
  fi
  read -r p_ok p_host p_port p_hasuser p_sni p_insec p_haspin p_obfs p_echpresent p_unknown < <(python3 -c '
import json, sys
d = json.loads(sys.argv[1])
print(d.get("ok"), d.get("host"), d.get("port"), d.get("has_user"),
      d.get("sni"), d.get("insecure"), d.get("has_pin"), d.get("obfs"),
      d.get("ech_present"), ",".join(d.get("unknown_params", [])))
' "$summary") || true
  if [ "$p_ok" != "True" ]; then
    err "Ссылка некорректна: $p_host $p_port"
    return 1
  fi
  info "Upstream: ${p_host}:${p_port}  sni=${p_sni:-?}  obfs=${p_obfs:-нет}  user=${p_hasuser}"
  # ECH: официальный клиент Hysteria 2 не поддерживает ECH в своём конфиге.
  # Молча продолжать без ech нельзя — подключение может не заработать, а
  # пользователь узнает об этом только по нерабочему маршруту. Отменяем всё
  # ДО каких-либо изменений конфигурации.
  if [ "$p_echpresent" = "True" ]; then
    err "В upstream-ссылке есть параметр ech, но клиент Hysteria 2 не поддерживает ECH."
    err "Настройка отменена, конфигурация не изменена. Используй upstream без ECH"
    err "или убери ech из ссылки, только если второй сервер реально его не требует."
    return 1
  fi
  if [ -n "$p_unknown" ] && [ "$p_unknown" != "None" ]; then
    warn "В ссылке есть не поддерживаемые параметры: $(echo "$p_unknown" | tr ',' ' ')"
    read -r -p "  Продолжить, ИГНОРИРУЯ их? [y/N]: " ans || ans=""
    [ "${ans,,}" = "y" ] || { warn "Отмена — конфигурация не изменена"; return 1; }
  fi
  if [ "$p_insec" = "True" ] && [ "$p_haspin" != "True" ]; then
    warn "В ссылке insecure=1 БЕЗ pinSHA256 — сертификат upstream не проверяется (риск MITM)."
    read -r -p "  Всё равно использовать такое подключение? [y/N]: " ans || ans=""
    [ "${ans,,}" = "y" ] || { warn "Отмена — конфигурация не изменена"; return 1; }
  fi

  mkdir -p "$CASCADE_DIR"
  # ссылка хранится в файле с правами 600; на экран и в логи — только маска
  local uri_tmp="$CASCADE_DIR/.upstream.uri.tmp.$$"
  printf '%s\n' "$url" > "$uri_tmp"
  chmod 600 "$uri_tmp"
  mv "$uri_tmp" "$CASCADE_DIR/upstream.uri"

  info "Создаю клиентский конфиг upstream (SOCKS5 127.0.0.1:$CASCADE_SOCKS_PORT)..."
  if ! py genclient-from-uri --out "$CASCADE_DIR/upstream.json" \
      --uri_file "$CASCADE_DIR/upstream.uri" \
      --socks_listen "127.0.0.1:$CASCADE_SOCKS_PORT"; then
    err "Не удалось создать конфиг upstream"
    return 1
  fi
  chown root:"$HY_USER" "$CASCADE_DIR/upstream.json"
  chmod 640 "$CASCADE_DIR/upstream.json"

  CASCADE_MODE="hy2"
  CASCADE_UPSTREAM_MASK=$(printf '%s' "$url" | py maskuri)
  save_state

  write_units
  info "Запускаю hy2-upstream и проверяю подключение к upstream..."
  systemctl enable hy2-upstream >/dev/null 2>&1
  systemctl restart hy2-upstream
  if ! systemctl is-active --quiet hy2-upstream; then
    err "hy2-upstream не запустился — проверь ссылку (journalctl -u hy2-upstream)"
    journalctl -u hy2-upstream -n 15 --no-pager 2>/dev/null | sed 's/^/    /' || true
    return 1
  fi
  if ! wait_for_tcp 127.0.0.1 "$CASCADE_SOCKS_PORT" 60; then
    err "Локальный SOCKS5 upstream не поднялся"
    return 1
  fi
  if ! cascade_check_egress; then
    warn "Upstream запущен, но проверка egress не прошла — каскад НЕ включён (fail-closed)."
    systemctl disable --now hy2-upstream >/dev/null 2>&1 || true
    CASCADE_MODE="none"; save_state
    return 1
  fi
  # если есть пользователи cascade, экземпляр обязан запуститься;
  # ошибка sync_route — ошибка всей операции (fail-closed сохраняется:
  # незапущенный hy2-cascade не даёт никакого выхода, в т.ч. прямого)
  if ! sync_route cascade; then
    err "Upstream работает, но hy2-cascade НЕ запустился — операция НЕ успешна"
    return 1
  fi
  ok "Каскад настроен: $CASCADE_UPSTREAM_MASK"
  info "Пользователей cascade сейчас: $(route_count cascade) — назначай маршрут в меню 6."
}

cascade_setup_socks5(){
  # Дополнительный режим: внешний SOCKS5 (основной — ссылка hysteria2)
  local url parsed host port user pass ans
  read -r -p "  SOCKS5 upstream (socks5://user:pass@host:port или host:port): " url || return 1
  [ -z "$url" ] && { warn "Отмена"; return 1; }
  # адрес (с паролем) передаётся через stdin, не через argv —
  # argv виден всем пользователям системы через ps
  parsed=$(printf '%s' "$url" | python3 -c '
import sys
from urllib.parse import urlsplit, unquote
s = sys.stdin.read().strip()
if "://" not in s:
    s = "socks5://" + s
try:
    u = urlsplit(s)
except ValueError as e:
    sys.exit("некорректный адрес: %s" % e)
if (u.scheme or "").lower() not in ("socks5", "socks5h", ""):
    sys.exit("ожидался socks5:// адрес")
host = u.hostname
port = u.port or 1080
if not host:
    sys.exit("нет хоста")
user = unquote(u.username) if u.username else ""
pw = unquote(u.password) if u.password else ""
print("%s\t%d\t%s\t%s" % (host, port, user, pw))
' 2>&1) || { err "$parsed"; return 1; }
  IFS=$'\t' read -r host port user pass <<< "$parsed"
  [ -n "$host" ] || { err "Не разобрал адрес"; return 1; }

  CASCADE_MODE="socks5"
  CASCADE_SOCKS_ADDR="$host:$port"
  CASCADE_SOCKS_USER="$user"
  # пароль — во временный файл 600, затем в окружение при генерации конфига
  CASCADE_SOCKS_PASS_FILE="$CASCADE_DIR/socks5.pass"
  mkdir -p "$CASCADE_DIR"
  printf '%s' "$pass" > "$CASCADE_DIR/socks5.pass"
  chmod 600 "$CASCADE_DIR/socks5.pass"
  CASCADE_SOCKS_PASS=$(cat "$CASCADE_DIR/socks5.pass")
  CASCADE_UPSTREAM_MASK="socks5://***@$host:$port"
  save_state

  write_units
  if ! sync_route cascade; then
    err "hy2-cascade НЕ запустился с внешним SOCKS5 — операция НЕ успешна"
    return 1
  fi
  if [ "$(route_count cascade)" -gt 0 ]; then
    cascade_check_egress || warn "Проверка egress не прошла — проверь внешний SOCKS5 (меню 9)."
  else
    info "Пользователей cascade пока нет — проверка egress будет доступна после назначения маршрута."
  fi
  ok "Каскад (внешний SOCKS5) настроен: $CASCADE_UPSTREAM_MASK"
}

cascade_remove(){
  systemctl disable --now hy2-cascade >/dev/null 2>&1 || true
  systemctl disable --now hy2-upstream >/dev/null 2>&1 || true
  CASCADE_MODE="none"
  CASCADE_UPSTREAM_MASK=""
  CASCADE_EGRESS_IP=""
  save_state
  warn "Каскад отключён. Пользователи маршрута cascade остановлены (прямого выхода у них нет)."
}

cascade_check_egress(){
  # Реальная проверка выхода через upstream: trace через локальный SOCKS5
  local trace ip vps
  if ! tcp_alive 127.0.0.1 "$CASCADE_SOCKS_PORT"; then
    err "SOCKS5 127.0.0.1:$CASCADE_SOCKS_PORT не отвечает — upstream не работает"
    return 1
  fi
  trace=$(trace_via_socks "$CASCADE_SOCKS_PORT")
  if [ -z "$trace" ]; then
    err "Запрос через upstream SOCKS5 не удался — upstream недоступен"
    return 1
  fi
  ip=$(trace_field "$trace" ip)
  vps=$(detect_public_ip || true)
  if [ -z "$vps" ]; then
    err "Публичный IP VPS не определён — убедиться, что каскад не идёт напрямую, нельзя (fail-closed)"
    return 1
  fi
  info "trace через каскад: ip=$ip loc=$(trace_field "$trace" loc) (IP этого VPS: $vps)"
  if [ -z "$ip" ]; then
    err "Не удалось определить внешний IP через каскад"
    return 1
  fi
  if [ "$ip" = "$vps" ]; then
    err "Внешний IP через каскад совпадает с IP этого VPS — каскад НЕ работает"
    return 1
  fi
  CASCADE_EGRESS_IP="$ip"
  save_state
  ok "Каскад работает: egress IP = $ip (запомнен для последующих проверок)"
  return 0
}

cascade_status(){
  line
  echo -e "  ${B}СТАТУС КАСКАДА${R}"
  line
  if ! cascade_configured; then
    warn "Upstream не настроен (меню 8)"
    return 1
  fi
  echo "  Режим        : $CASCADE_MODE"
  echo "  Upstream     : ${CASCADE_UPSTREAM_MASK:-?}"
  local st
  st=$(systemctl is-active hy2-upstream 2>/dev/null || true)
  echo "  hy2-upstream : ${st:-unknown}  (SOCKS5 127.0.0.1:$CASCADE_SOCKS_PORT)"
  st=$(systemctl is-active hy2-cascade 2>/dev/null || true)
  echo "  hy2-cascade  : ${st:-unknown}  (UDP $PORT_CASCADE, пользователей: $(route_count cascade))"
  echo "  Egress IP    : ${CASCADE_EGRESS_IP:-не проверялся}"
  cascade_check_egress || true
  line
}

# ----------------------------------------------------------------------------
#  Проверка маршрутов реальным пользовательским трафиком
# ----------------------------------------------------------------------------
check_route(){
  # Поднимает временного клиента Hysteria 2 с ключом реального пользователя
  # маршрута и проверяет egress через его ссылку.
  local route="$1" u pass cli_port cfg log trace ip w vps expect
  u=$(route_users "$route" | head -n1)
  if [ -z "$u" ]; then
    warn "маршрут $route: нет пользователей — проверка невозможна (SKIP)"
    return 2
  fi
  if ! route_active_ok "$route"; then
    warn "маршрут $route не настроен/выключен (SKIP)"
    return 2
  fi
  if ! systemctl is-active --quiet "hy2-$route"; then
    warn "hy2-$route не активен (SKIP) — сначала sync/перезапуск"
    return 2
  fi
  pass=$(user_pass "$u")
  if [ -z "$pass" ]; then
    warn "маршрут $route: пустой пароль пользователя $u (SKIP)"
    return 2
  fi
  cli_port=$(find_free_tcp_port) || { err "нет свободного локального порта"; return 1; }
  cfg=$(mktemp /tmp/hy2check.XXXXXX.json)
  log=$(mktemp /tmp/hy2check.XXXXXX.log)
  local srvhost
  srvhost="$SERVER_HOST"
  [ -n "$srvhost" ] || srvhost="$DOMAIN"
  if [ -z "$srvhost" ]; then
    err "Не известен адрес сервера (SERVER_HOST/DOMAIN) — проверка невозможна"
    rm -f "$cfg" "$log"; return 1
  fi
  srvhost=$(py hostport "$srvhost" "$(port_for_route "$route")")
  local sni insecure pin
  if [ "$TLS_MODE" = "acme" ]; then
    sni="$DOMAIN"; insecure=0; pin=""
  else
    # самоподписанный сертификат: цепочку проверить нельзя, поэтому
    # insecure=1 ОБЯЗАТЕЛЬНО вместе с pinSHA256 (не голый insecure)
    sni="$SNI"; insecure=1; pin=$(cert_pin_b64 || true)
  fi
  # Server auth is type=userpass: the client must send "username:password",
  # not the password alone. Send it through stdin, never argv/ps.
  if ! printf '%s:%s' "$u" "$pass" | py genclient-from-user \
      --out "$cfg" --server "$srvhost" --sni "$sni" \
      --insecure "$insecure" --pin "$pin" \
      --socks_listen "127.0.0.1:$cli_port"; then
    err "не удалось создать временный клиентский конфиг"
    rm -f "$cfg" "$log"; return 1
  fi
  chmod 600 "$cfg"
  local rc=0
  "$HY_BIN" client -c "$cfg" > "$log" 2>&1 &
  local cpid=$!
  if ! wait_for_tcp 127.0.0.1 "$cli_port" 40; then
    err "маршрут $route: временный клиент не поднялся"
    sed 's/^/    /' "$log" | tail -n 10
    kill "$cpid" 2>/dev/null || true
    rm -f "$cfg" "$log"
    return 1
  fi
  trace=$(curl -4 -fsS --max-time 25 --socks5-hostname "127.0.0.1:$cli_port" \
    https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null || true)
  kill "$cpid" 2>/dev/null || true
  wait "$cpid" 2>/dev/null || true
  rm -f "$cfg" "$log"
  if [ -z "$trace" ]; then
    err "маршрут $route: запрос через клиентскую ссылку не удался"
    return 1
  fi
  ip=$(trace_field "$trace" ip)
  w=$(trace_field "$trace" warp)
  vps=$(detect_public_ip || true)
  if [ -z "$vps" ]; then
    err "маршрут $route: публичный IP VPS не определён — сверить egress нельзя"
    return 1
  fi
  if [ -z "$ip" ]; then
    err "маршрут $route: в trace нет внешнего IP"
    return 1
  fi
  case "$route" in
    direct)
      if [ "$ip" = "$vps" ]; then expect="PASS"; else expect="FAIL"; fi
      ;;
    warp)
      if [ "$w" = "on" ] && [ "$ip" != "$vps" ]; then expect="PASS"; else expect="FAIL"; fi
      ;;
    cascade)
      if [ "$ip" != "$vps" ] && { [ -z "$CASCADE_EGRESS_IP" ] || [ "$ip" = "$CASCADE_EGRESS_IP" ]; }; then
        expect="PASS"
      else
        expect="FAIL"
      fi
      ;;
  esac
  if [ "$expect" = "PASS" ]; then
    ok "маршрут $route: egress IP=$ip warp=$w — СООТВЕТСТВУЕТ ОЖИДАНИЮ"
    return 0
  fi
  err "маршрут $route: egress IP=$ip warp=$w (ожидалось иначе) — НЕ СООТВЕТСТВУЕТ"
  return 1
}

check_ip_routes(){
  load_state
  local vps
  vps=$(detect_public_ip || true)
  if [ -z "$vps" ]; then
    line
    err "Публичный IP этого VPS не определён — проверка маршрутов НЕВОЗМОЖНА"
    err "Проверь сеть VPS (curl -4 https://api.ipify.org) и повтори позже."
    return 1
  fi
  line
  echo -e "  ${B}ПРОВЕРКА ВНЕШНЕГО IP КАЖДОГО МАРШРУТА (реальный трафик)${R}"
  echo "  Публичный IP этого VPS: $vps"
  line
  local rc_total=0 r
  for r in direct warp cascade; do
    check_route "$r" || rc_total=1
  done
  return "$rc_total"
}


# ----------------------------------------------------------------------------
#  Ссылки пользователей
# ----------------------------------------------------------------------------
ue(){
  # URL-кодирование одного значения
  python3 -c 'import sys, urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"
}

build_uri(){
  # $1 = пользователь, $2 = маршрут
  local name="$1" route="$2" pass host sni pin frag
  pass=$(user_pass "$name")
  [ -n "$pass" ] || { err "у $name пустой пароль"; return 1; }
  host="$SERVER_HOST"
  [ -n "$host" ] || host="$DOMAIN"
  [ -n "$host" ] || { err "не задан SERVER_HOST/DOMAIN — пройди установку (меню 1)"; return 1; }
  local auth
  auth="$(ue "$name"):$(ue "$pass")"
  if [ "$TLS_MODE" = "acme" ]; then
    sni="$DOMAIN"
  else
    sni="$SNI"
    pin=$(cert_pin_b64 || true)
  fi
  frag=$(ue "$name-$route")
  local q
  q="sni=$(ue "$sni")"
  if [ "$TLS_MODE" != "acme" ]; then
    # самоподписанный сертификат: insecure=1 вместе с pinSHA256
    q="$q&insecure=1"
    if [ -n "$pin" ]; then
      q="$q&pinSHA256=$pin"
    fi
  fi
  echo "hysteria2://$auth@$(py hostport "$host" "$(port_for_route "$route")")/?$q#$frag"
}

show_user_key(){
  local name="$1" route uri
  if ! user_exists "$name"; then err "Нет пользователя: $name"; return 1; fi
  route=$(user_route "$name")
  uri=$(build_uri "$name" "$route") || return 1
  line
  echo -e "  ${B}Пользователь :${R} $name"
  echo -e "  ${B}Маршрут      :${R} $route — $(route_desc "$route")"
  echo -e "  ${B}Создан       :${R} $(user_created "$name")"
  echo -e "  ${B}Ссылка       :${R}"
  echo "  $uri"
  line
  case "$route" in
    warp)
      [ "$WARP_ENABLED" = "yes" ] || warn "WARP выключен — ключ заработает только после включения WARP (меню 7)"
      ;;
    cascade)
      cascade_configured || warn "Каскад не настроен — ключ заработает только после настройки (меню 8)"
      ;;
  esac
  mkdir -p "$BASE/qr" "$BASE/sub"
  if command -v qrencode >/dev/null 2>&1; then
    qrencode -t ANSIUTF8 "$uri"
    if qrencode -t PNG -o "$BASE/qr/${name}-${route}.png" -s 8 -m 2 "$uri" 2>/dev/null; then
      chmod 600 "$BASE/qr/${name}-${route}.png"
      echo "  QR PNG: $BASE/qr/${name}-${route}.png"
    fi
  else
    warn "qrencode не установлен — QR-код недоступен"
  fi
  umask 077
  printf '%s\n' "$uri" > "$BASE/sub/${name}-${route}.raw"
  printf '%s' "$uri" | base64 -w0 > "$BASE/sub/${name}-${route}.b64"
  echo "  Файлы: $BASE/sub/${name}-${route}.raw / .b64 (права 600)"
  return 0
}

# ----------------------------------------------------------------------------
#  Пользователи: создание, удаление, маршрут
# ----------------------------------------------------------------------------
user_add(){
  local name="$1" route="${2:-direct}" pass
  validate_username "$name" || { err "Имя: только A-Za-z0-9_.- , до 32 символов"; return 1; }
  port_for_route "$route" >/dev/null || { err "Неизвестный маршрут: $route"; return 1; }
  if user_exists "$name"; then
    err "Пользователь $name уже существует"
    return 1
  fi
  mkdir -p "$USERS_DIR/$name"
  pass=$(openssl rand -base64 32 | tr -dc 'A-Za-z0-9' | cut -c1-20)
  [ -n "$pass" ] || { err "не удалось сгенерировать пароль"; return 1; }
  printf '%s' "$pass" > "$USERS_DIR/$name/pass"
  printf '%s' "$route" > "$USERS_DIR/$name/route"
  date '+%Y-%m-%d %H:%M:%S' > "$USERS_DIR/$name/created"
  chmod 700 "$USERS_DIR/$name"
  chmod 600 "$USERS_DIR/$name/pass" "$USERS_DIR/$name/route" "$USERS_DIR/$name/created"
  ok "Пользователь $name создан (маршрут: $route)"
  if ! sync_route "$route"; then
    warn "Экземпляр маршрута $route не запустился — смотри ошибки выше"
    return 1
  fi
  return 0
}

user_del(){
  local name="$1"
  user_exists "$name" || { err "Нет пользователя $name"; return 1; }
  local route
  route=$(user_route "$name")
  rm -rf -- "${USERS_DIR:?}/$name"
  rm -f "$BASE/qr/${name}."*.png "$BASE/sub/${name}."* 2>/dev/null || true
  ok "Пользователь $name удалён"
  sync_route "$route" || true
  return 0
}

user_set_route(){
  local name="$1" route="$2" old
  user_exists "$name" || { err "Нет пользователя $name"; return 1; }
  port_for_route "$route" >/dev/null || { err "Неизвестный маршрут: $route"; return 1; }
  old=$(user_route "$name")
  if [ "$route" = "warp" ] && [ "$WARP_ENABLED" != "yes" ]; then
    warn "WARP выключен — пользователь сохранён в маршруте warp, но работать будет только после включения WARP"
  fi
  if [ "$route" = "cascade" ] && ! cascade_configured; then
    warn "Каскад не настроен — пользователь сохранён в маршруте cascade, но работать не будет до настройки"
  fi
  printf '%s' "$route" > "$USERS_DIR/$name/route"
  chmod 600 "$USERS_DIR/$name/route"
  ok "Пользователь $name: $old -> $route ($(route_desc "$route"))"
  [ "$old" != "$route" ] && { sync_route "$old" || warn "маршрут $old не пересобран (см. выше)"; } || true
  sync_route "$route" || warn "Маршрут $route не запустился"
  info "Порт изменился — выдай пользователю новую ссылку (меню 5)"
  return 0
}

# ----------------------------------------------------------------------------
#  Пакеты, sysctl, firewall, установка самого скрипта
# ----------------------------------------------------------------------------
apt_deps(){
  export DEBIAN_FRONTEND=noninteractive
  info "apt-get update..."
  apt-get update -y || { err "apt-get update не прошёл"; return 1; }
  info "apt-get install зависимостей..."
  apt-get install -y --no-install-recommends \
    curl ca-certificates openssl qrencode iproute2 python3 unzip certbot \
    || { err "apt-get install не прошёл"; return 1; }
  ok "Системные зависимости установлены"
}

tune_sysctl(){
  local f=/etc/sysctl.d/99-hysteria.conf tmp
  tmp="$f.tmp.$$"
  {
    echo "net.core.rmem_max=16777216"
    echo "net.core.wmem_max=16777216"
  } > "$tmp"
  mv "$tmp" "$f"
  chmod 644 "$f"
  if sysctl --system >/dev/null 2>&1; then
    ok "sysctl: UDP-буферы увеличены (rmem/wmem 16MiB)"
  else
    warn "sysctl --system вернул ошибку — буферы могли не примениться"
  fi
}

ufw_allow_80(){
  # Должно выполняться ДО запроса сертификата: иначе при активном ufw
  # ACME HTTP-01 challenge не пройдёт.
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    if ufw allow 80/tcp comment 'hy2-manager acme' >/dev/null 2>&1; then
      ok "ufw: открыт TCP 80 (ACME HTTP-01) — до запроса сертификата"
    else
      warn "ufw: не удалось открыть TCP 80 — ACME HTTP-01 может не пройти"
    fi
  fi
}

ufw_rules(){
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    local p
    for p in "$PORT_DIRECT" "$PORT_WARP" "$PORT_CASCADE"; do
      if ufw allow "$p"/udp comment 'hy2-manager' >/dev/null 2>&1; then
        ok "ufw: открыт UDP $p"
      else
        warn "ufw: не удалось открыть UDP $p — проверь вручную"
      fi
    done
    if [ "$TLS_MODE" = "acme" ]; then
      if ufw allow 80/tcp comment 'hy2-manager acme' >/dev/null 2>&1; then
        ok "ufw: открыт TCP 80 (ACME HTTP-01)"
      else
        warn "ufw: не удалось открыть TCP 80 — ACME может не пройти"
      fi
    fi
    info "Существующие правила (включая SSH) не изменялись; ufw сам не включается."
  else
    info "ufw не активен — ничего не менял. Открой UDP $PORT_DIRECT/$PORT_WARP/$PORT_CASCADE в облачном firewall, если он есть."
  fi
}

install_self(){
  extract_py "$LIB_DIR/hy2.py" || return 1
  if [ "$SELF_PATH" != "$SELF_BIN" ]; then
    install -m 755 "$SELF_PATH" "$SELF_BIN"
    ok "Скрипт установлен как $SELF_BIN (команды: hy2-manager status|selftest|...)"
  fi
}

create_hy_user(){
  if id -u "$HY_USER" >/dev/null 2>&1; then return 0; fi
  useradd --system --no-create-home --shell /usr/sbin/nologin "$HY_USER" \
    || { err "не удалось создать системного пользователя $HY_USER"; return 1; }
  ok "Создан системный пользователь $HY_USER"
}

setup_dirs(){
  mkdir -p "$BASE" "$USERS_DIR" "$TLS_DIR" "$WARP_DIR" "$CASCADE_DIR" "$BASE/qr" "$BASE/sub" "$BACKUP_DIR"
  # Службы идут от пользователя hysteria: каталоги с их конфигами —
  # root:hysteria 750, сами конфиги 640 root:hysteria (ставятся рядом).
  chown root:"$HY_USER" "$BASE" "$TLS_DIR" "$WARP_DIR" "$CASCADE_DIR" "$BASE/qr" "$BASE/sub"
  chmod 750 "$BASE" "$TLS_DIR" "$WARP_DIR" "$CASCADE_DIR" "$BASE/qr" "$BASE/sub"
  # Пароли пользователей читает только root (генерация конфигов) — 700 root:root
  chown root:root "$USERS_DIR"
  chmod 700 "$USERS_DIR"
  chmod 750 "$BACKUP_DIR"
}

verify_service_read_access(){
  # Проверка того, что пользователь hysteria реально может прочитать все
  # конфиги, нужные службам, и не может — секреты пользователей.
  local f bad=""
  if ! command -v runuser >/dev/null 2>&1 || ! id -u "$HY_USER" >/dev/null 2>&1; then
    warn "runuser/пользователь $HY_USER недоступны — проверку прав пропускаю"
    return 0
  fi
  for f in "$BASE/direct.json" "$BASE/warp.json" "$BASE/cascade.json" \
           "$WARP_DIR/xray-config.json" "$CASCADE_DIR/upstream.json" \
           "$TLS_CERT" "$TLS_KEY"; do
    [ -f "$f" ] || continue
    if ! runuser -u "$HY_USER" -- test -r "$f" 2>/dev/null; then
      err "пользователь $HY_USER не может прочитать $f"
      bad=1
    fi
  done
  # секреты пользователей не должны быть доступны службам
  if [ -d "$USERS_DIR" ] && runuser -u "$HY_USER" -- test -r "$USERS_DIR" 2>/dev/null; then
    err "$USERS_DIR читается пользователем $HY_USER (должен быть 700 root)"
    bad=1
  fi
  if [ -n "$bad" ]; then
    err "Права доступа настроены неверно (см. ошибки выше)"
    return 1
  fi
  ok "Права доступа: конфиги читает $HY_USER, секреты пользователей закрыты"
}

record_versions(){
  local f="$BASE/versions.lock"
  {
    echo "hysteria $VER_HYSTERIA $(sha256sum "$HY_BIN" 2>/dev/null | awk '{print $1}')"
    echo "xray $VER_XRAY $(sha256sum "$XRAY_BIN" 2>/dev/null | awk '{print $1}')"
    echo "wgcf $VER_WGCF $(sha256sum "$WGCF_BIN" 2>/dev/null | awk '{print $1}')"
  } > "$f"
  chmod 600 "$f"
}

# ----------------------------------------------------------------------------
#  Установка
# ----------------------------------------------------------------------------
check_dns_a(){
  # $1 домен, $2 ожидаемый публичный IPv4
  python3 - "$1" "$2" <<'PYEOF'
import socket, sys
dom, pub = sys.argv[1], sys.argv[2]
try:
    infos = socket.getaddrinfo(dom, None, socket.AF_INET)
    ips = sorted({i[4][0] for i in infos})
except OSError as e:
    print("FAIL|DNS A-запись для %s не разрешается: %s" % (dom, e))
    sys.exit(0)
if pub in ips:
    print("OK|A=%s" % ",".join(ips))
else:
    print("MISMATCH|A=%s, публичный IP сервера=%s" % (",".join(ips), pub))
PYEOF
}

do_install(){
  require_root
  load_state
  line
  echo -e "  ${B}УСТАНОВКА HYSTERIA 2 MANAGER (Ubuntu 24.04, amd64)${R}"
  line

  if [ -f "$STATE_FILE" ]; then
    local ans
    read -r -p "  Система уже настраивалась. Перенастроить заново (пользователи сохранятся)? [y/N]: " ans || ans=""
    [ "${ans,,}" = "y" ] || { info "Отмена"; return 0; }
  fi

  apt_deps || return 1
  create_hy_user || return 1
  setup_dirs
  install_hysteria_bin || { err "Hysteria не установлен"; return 1; }
  install_wgcf_bin || warn "wgcf не установлен — маршрут WARP пока недоступен (поставится из меню 7)"
  install_xray_bin || warn "Xray не установлен — маршрут WARP пока недоступен (поставится из меню 7)"
  record_versions
  ok "Hysteria: $("$HY_BIN" version 2>/dev/null | head -n1 || echo '?')"

  local pub_ip
  pub_ip=$(detect_public_ip) || { err "Не удалось определить публичный IPv4 (curl к api.ipify.org)"; return 1; }
  ok "Публичный IPv4 сервера: $pub_ip"

  # --- TLS ---
  echo
  echo "  Тип TLS:"
  echo "    1) Let's Encrypt (ввести собственный домен; нужен свободный TCP/80)"
  echo "    2) Самоподписанный сертификат (по IP, ссылки с pinSHA256; вариант по умолчанию)"
  local tls_choice dom email acheck
  read -r -p "  Выбор [2]: " tls_choice || tls_choice=2
  if [ "${tls_choice:-2}" = "1" ]; then
    read -r -p "  Собственный домен для Let's Encrypt (обязательно, без значения по умолчанию): " dom || dom=""
    if [ -z "$dom" ]; then
      err "Домен не введён. Повтори установку и выбери TLS 2 либо укажи собственный домен."
      return 1
    fi
    acheck=$(check_dns_a "$dom" "$pub_ip")
    read -r a_status a_msg <<< "$(echo "$acheck" | head -n1 | cut -d'|' -f1) $(echo "$acheck" | head -n1 | cut -d'|' -f2-)"
    if [ "$a_status" != "OK" ]; then
      err "DNS-проверка не прошла: $a_msg"
      err "Создай A-запись $dom -> $pub_ip и повтори установку."
      return 1
    fi
    ok "DNS: $a_msg"
    if port_busy_tcp 80; then
      err "TCP/80 занят — ACME HTTP-01 не пройдёт. Освободи порт и повтори."
      ss -ltnH 2>/dev/null | grep ':80 ' | sed 's/^/    /' || true
      return 1
    fi
    ufw_allow_80   # правило для TCP/80 — ДО certbot, не после
    read -r -p "  Email для Let's Encrypt: " email || email=""
    [ -z "$email" ] && { err "Email обязателен для ACME"; return 1; }
    info "Получаю сертификат (standalone HTTP-01)..."
    if ! certbot certonly --standalone --non-interactive --agree-tos \
        -m "$email" -d "$dom" --cert-name "$dom"; then
      err "certbot не смог выпустить сертификат. Проверь: домен -> $pub_ip, порт 80 открыт снаружи."
      return 1
    fi
    TLS_MODE="acme"; DOMAIN="$dom"; ACME_EMAIL="$email"; SNI="$dom"; SERVER_HOST="$dom"
    install_certs_from_le "/etc/letsencrypt/live/$dom" || return 1
    write_le_deploy_hook
    if systemctl list-unit-files 2>/dev/null | grep -q '^certbot.timer'; then
      if systemctl enable --now certbot.timer >/dev/null 2>&1; then
        ok "Автопродление: certbot.timer включён + deploy-hook перезапустит службы"
      else
        warn "certbot.timer ЕСТЬ, но не включился — продление не настроено, сделай вручную"
      fi
    else
      warn "certbot.timer не найден — настрой продление вручную"
    fi
  else
    TLS_MODE="selfsigned"
    local _sni _host
    read -r -p "  SNI для маскировки [www.bing.com]: " _sni || _sni=""
    SNI="${_sni:-www.bing.com}"
    gen_selfsigned "$SNI" || return 1
    read -r -p "  Адрес сервера в ссылках [$pub_ip]: " _host || _host=""
    SERVER_HOST="${_host:-$pub_ip}"
  fi

  # --- порты ---
  local _p
  while true; do
    read -r -p "  UDP-порт direct [$PORT_DIRECT]: " _p || _p=""
    PORT_DIRECT="${_p:-$PORT_DIRECT}"
    read -r -p "  UDP-порт warp   [$PORT_WARP]: " _p || _p=""
    PORT_WARP="${_p:-$PORT_WARP}"
    read -r -p "  UDP-порт cascade [$PORT_CASCADE]: " _p || _p=""
    PORT_CASCADE="${_p:-$PORT_CASCADE}"
    if [[ "$PORT_DIRECT$PORT_WARP$PORT_CASCADE" =~ ^[0-9]+$ ]] \
       && [ "$PORT_DIRECT" != "$PORT_WARP" ] && [ "$PORT_DIRECT" != "$PORT_CASCADE" ] \
       && [ "$PORT_WARP" != "$PORT_CASCADE" ]; then
      local busy=0
      if port_busy_udp "$PORT_DIRECT"; then warn "UDP $PORT_DIRECT уже занят"; busy=1; fi
      if port_busy_udp "$PORT_WARP"; then warn "UDP $PORT_WARP уже занят"; busy=1; fi
      if port_busy_udp "$PORT_CASCADE"; then warn "UDP $PORT_CASCADE уже занят"; busy=1; fi
      if [ "$busy" -eq 0 ]; then break; fi
      warn "Занятые порты принадлежат другой службе — выбери другие или останови её."
    else
      warn "Порты должны быть числами и не совпадать между собой"
    fi
  done

  save_state
  write_units
  tune_sysctl
  install_self || { err "Не удалось установить сам менеджер (hy2.py)"; return 1; }
  ufw_rules
  if ! sync_all; then
    err "Обязательный маршрут direct не запустился — установка НЕ завершена"
    return 1
  fi

  if [ "$(users_list | wc -l)" -eq 0 ]; then
    local a
    read -r -p "  Создать первого пользователя? Имя [user1, Enter = создать]: " a || a=""
    a="${a:-user1}"
    user_add "$a" direct || { err "Не удалось создать первого пользователя"; return 1; }
    show_user_key "$a" || true
  fi

  # обязательный маршрут direct обязан быть активен, иначе установка не успешна
  if ! systemctl is-active --quiet hy2-direct; then
    err "hy2-direct не активен — установка НЕ завершена"
    journalctl -u hy2-direct -n 15 --no-pager 2>/dev/null | sed 's/^/    /' || true
    return 1
  fi
  verify_service_read_access || return 1

  ok "Установка завершена."
  info "Открыть меню: sudo hy2-manager"
  info "Дальше: пункт 7 — WARP, пункт 8 — каскад, пункт 6 — маршруты; самопроверка: sudo hy2-manager selftest."
}

update_components(){
  require_root
  load_state
  info "Обновляю бинарники (версии зафиксированы в скрипте; переопределяются HY2_*_VERSION)..."
  # Сначала ВСЁ скачивается во временный каталог и проверяется по sha256.
  # Старые бинарники не трогаются, пока новая версия не прошла проверку.
  local tmpd failed=""
  tmpd=$(mktemp -d) || { err "нет места для временного каталога"; return 1; }
  install_hysteria_bin "$tmpd/hysteria" force || failed="hysteria"
  if [ -z "$failed" ]; then
    install_xray_bin "$tmpd/xray" force || failed="xray"
  fi
  if [ -n "$failed" ]; then
    err "Обновление $failed не удалось — старые бинарники НЕ тронуты"
    rm -rf "$tmpd"
    return 1
  fi
  install_wgcf_bin "$tmpd/wgcf" force || warn "wgcf не обновлён (осталась прежняя версия)"
  # атомарная замена с сохранением .prev для отката; при первой же ошибке
  # замены откатываются ВСЕ уже заменённые бинарники
  local b src
  for b in "$HY_BIN:$tmpd/hysteria" "$XRAY_BIN:$tmpd/xray" "$WGCF_BIN:$tmpd/wgcf"; do
    src="${b#*:}"; b="${b%%:*}"
    [ -f "$src" ] || continue
    [ -f "$b" ] && cp -a "$b" "$b.prev"
    if ! install -m 755 "$src" "$b"; then
      failed="замена $b"
      break
    fi
  done
  rm -rf "$tmpd"
  if [ -n "$failed" ]; then
    err "$failed не удалась — ОТКАТ всех уже заменённых бинарников"
    if rollback_bins; then
      err "Откат выполнен — система в прежнем состоянии. Обновление НЕ применено."
    else
      err "ОТКАТ ЗАВЕРШИЛСЯ С ОШИБКАМИ — проверь бинарники вручную:"
      err "  ls -l '$HY_BIN' '$XRAY_BIN' '$WGCF_BIN'*.prev"
    fi
    return 1
  fi
  record_versions
  # перезапуск всех включённых служб; каждая ошибка запомниается
  local bad_restart="" svc
  for svc in xray-warp hy2-direct hy2-warp hy2-upstream hy2-cascade; do
    systemctl is-enabled "$svc" >/dev/null 2>&1 || continue
    if systemctl restart "$svc"; then ok "$svc перезапущен"; else bad_restart="$bad_restart $svc"; fi
  done
  sleep 3
  # проверяем активность КАЖДОЙ включённой службы, не только hy2-direct
  local bad_active=""
  for svc in xray-warp hy2-direct hy2-warp hy2-upstream hy2-cascade; do
    systemctl is-enabled "$svc" >/dev/null 2>&1 || continue
    systemctl is-active --quiet "$svc" || bad_active="$bad_active $svc"
  done
  if [ -n "$bad_restart" ] || [ -n "$bad_active" ]; then
    err "После обновления НЕ работают:$bad_restart$bad_active"
    err "ОТКАТ всех бинарников на предыдущие версии (*.prev)"
    if rollback_bins; then
      local still_bad=""
      for svc in xray-warp hy2-direct hy2-warp hy2-upstream hy2-cascade; do
        systemctl is-enabled "$svc" >/dev/null 2>&1 || continue
        systemctl is-active --quiet "$svc" || still_bad="$still_bad $svc"
      done
      if [ -z "$still_bad" ]; then
        warn "Откат выполнен, все службы работают. Обновление НЕ применено."
      else
        err "Откат выполнен, но НЕ восстановились:$still_bad — проверь journalctl -u <служба>"
      fi
    else
      err "ОТКАТ ЗАВЕРШИЛСЯ С ОШИБКАМИ (частичное восстановление) — проверь вручную:"
      err "  ls -l '$HY_BIN' '$XRAY_BIN' '$WGCF_BIN'*.prev"
    fi
    return 1
  fi
  ok "Обновление завершено (предыдущие версии сохранены в *.prev)"
}

rollback_bins(){
  # Восстанавливает бинарники из *.prev и перезапускает службы.
  # Успех — ТОЛЬКО если каждый найденный *.prev реально восстановлен
  # (целевой бинарник существует и исполняем). Частичный откат и отсутствие
  # *.prev — ошибка; вызывающий код обязан сообщать об этом, а не о успехе.
  local b failed="" restored=0
  for b in "$HY_BIN" "$XRAY_BIN" "$WGCF_BIN"; do
    [ -e "$b.prev" ] || continue
    if [ ! -f "$b.prev" ]; then
      # бэкап есть, но это не обычный файл — восстановить из него нельзя
      err "повреждённый бэкап $(basename "$b").prev — восстановление невозможно"
      failed="$failed $(basename "$b")"
      continue
    fi
    if install -m 755 "$b.prev" "$b" && [ -f "$b" ] && [ -x "$b" ]; then
      ok "восстановлен $(basename "$b") из .prev"
      restored=$((restored + 1))
    else
      err "НЕ удалось восстановить $(basename "$b") из .prev"
      failed="$failed $(basename "$b")"
    fi
  done
  if [ "$restored" -eq 0 ]; then
    warn "*.prev не найдены — откатывать нечего"
    return 1
  fi
  if [ -n "$failed" ]; then
    err "Откат ЧАСТИЧНЫЙ, не восстановлены:$failed — проверь вручную:"
    err "  ls -l '$HY_BIN' '$XRAY_BIN' '$WGCF_BIN'"
    return 1
  fi
  record_versions
  local svc restart_failed="" inactive_failed=""
  local -a enabled_svcs=()
  # Перезапуск каждой включённой службы обязателен: не прячем ошибки
  # systemctl restart за || true, иначе restore_bins сообщит ложный успех.
  for svc in hy2-direct xray-warp hy2-warp hy2-upstream hy2-cascade; do
    if systemctl is-enabled "$svc" >/dev/null 2>&1; then
      enabled_svcs+=("$svc")
      if ! systemctl restart "$svc"; then
        err "не удалось перезапустить службу $svc после отката"
        restart_failed="$restart_failed $svc"
      fi
    fi
  done
  sleep 3
  # Даже успешный код restart недостаточен: убеждаемся, что unit остался active.
  for svc in "${enabled_svcs[@]}"; do
    if ! systemctl is-active --quiet "$svc"; then
      err "служба $svc не активна после отката"
      inactive_failed="$inactive_failed $svc"
    fi
  done
  if [ -n "$restart_failed" ] || [ -n "$inactive_failed" ]; then
    err "Откат бинарников выполнен, но запуск служб НЕ подтверждён."
    [ -z "$restart_failed" ] || err "Ошибки restart:$restart_failed"
    [ -z "$inactive_failed" ] || err "Неактивны:$inactive_failed"
    return 1
  fi
  return 0
}

restore_bins(){
  # Явный откат из меню/командной строки
  require_root
  if rollback_bins; then
    ok "Бинарники восстановлены из *.prev, службы перезапущены"
  else
    err "Откат не выполнен"
    return 1
  fi
}

# ----------------------------------------------------------------------------
#  Резервное копирование / восстановление
# ----------------------------------------------------------------------------
do_backup(){
  require_root
  load_state
  mkdir -p "$BACKUP_DIR"
  local ts f
  ts=$(date '+%Y%m%d-%H%M%S')
  f="$BACKUP_DIR/hy2-backup-$ts.tar.gz"
  local -a inc=(etc/hysteria)
  local uf
  for uf in "$UNIT_DIR"/hy2-*.service "$UNIT_DIR"/xray-warp.service; do
    [ -f "$uf" ] && inc+=("${uf#/}") || true
  done
  if ! tar -czf "$f" -C / "${inc[@]}" 2>/dev/null; then
    err "tar не смог создать архив"
    rm -f "$f"
    return 1
  fi
  chmod 600 "$f"
  ls -1t "$BACKUP_DIR"/hy2-backup-*.tar.gz | tail -n +11 | xargs -r rm -f --
  ok "Бэкап создан: $f (содержит секреты, права 600; хранятся последние 10)"
}

do_restore(){
  require_root
  load_state
  local arr=() f i=1 sel
  while IFS= read -r f; do arr+=("$f"); done < <(ls -1t "$BACKUP_DIR"/hy2-backup-*.tar.gz 2>/dev/null)
  [ "${#arr[@]}" -gt 0 ] || { warn "Бэкапов нет ($BACKUP_DIR)"; return 1; }
  for f in "${arr[@]}"; do printf "  %2d) %s\n" "$i" "$(basename "$f")"; i=$((i + 1)); done
  read -r -p "  Номер бэкапа (0 = отмена): " sel || return 0
  [ "$sel" = "0" ] && return 0
  [[ "$sel" =~ ^[0-9]+$ ]] && [ "$sel" -ge 1 ] && [ "$sel" -le "${#arr[@]}" ] \
    || { err "Неверный номер"; return 1; }
  f="${arr[$((sel - 1))]}"
  local tmp; tmp=$(mktemp -d)
  if ! tar -xzf "$f" -C "$tmp"; then err "Архив повреждён"; rm -rf "$tmp"; return 1; fi
  # валидация конфигов ДО замены живых
  local bad=0 j
  for j in "$tmp"/etc/hysteria/*.json "$tmp"/etc/hysteria/*/*.json; do
    [ -f "$j" ] || continue
    python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$j" || bad=1
  done
  if [ "$bad" -ne 0 ]; then err "В бэкапе есть битые конфиги — восстановление прервано"; rm -rf "$tmp"; return 1; fi
  read -r -p "  Остановить службы и восстановить из $(basename "$f")? [y/N]: " sel || sel=""
  [ "${sel,,}" = "y" ] || { rm -rf "$tmp"; info "Отмена"; return 0; }
  local svc
  for svc in hy2-direct hy2-warp hy2-cascade hy2-upstream xray-warp; do
    systemctl stop "$svc" >/dev/null 2>&1 || true
  done
  do_backup >/dev/null 2>&1 || true   # страховочная копия текущего состояния
  rm -rf "$BASE"
  cp -a "$tmp/etc/hysteria" "$BASE"
  if ls "$tmp"/etc/systemd/system/*.service >/dev/null 2>&1; then
    cp -a "$tmp"/etc/systemd/system/*.service /etc/systemd/system/
  fi
  rm -rf "$tmp"
  # права на файлы приходят из архива (root:hysteria), каталоги чинит setup_dirs
  setup_dirs
  systemctl daemon-reload
  for svc in xray-warp hy2-direct hy2-warp hy2-upstream hy2-cascade; do
    systemctl is-enabled "$svc" >/dev/null 2>&1 && systemctl restart "$svc" || true
  done
  ok "Восстановление завершено. Проверь: hy2-manager status && hy2-manager check-all"
}

# ----------------------------------------------------------------------------
#  Статус
# ----------------------------------------------------------------------------
show_status(){
  load_state
  line
  echo -e "  ${B}СТАТУС СИСТЕМЫ${R}"
  line
  local u st
  for u in hy2-direct hy2-warp hy2-cascade hy2-upstream xray-warp; do
    if systemctl cat "$u" >/dev/null 2>&1; then
      st=$(systemctl is-active "$u" 2>/dev/null || true)
      en=$(systemctl is-enabled "$u" 2>/dev/null || true)
      case "$st" in
        active) echo -e "  ${GRN}●${R} $u: active (enabled=$en)" ;;
        *)      echo -e "  ${YEL}○${R} $u: ${st:-unknown} (enabled=$en)" ;;
      esac
    fi
  done
  echo
  echo "  TLS: $TLS_MODE  SNI: $SNI  Хост в ссылках: ${SERVER_HOST:-$DOMAIN}"
  echo "  Порты (UDP): direct=$PORT_DIRECT  warp=$PORT_WARP  cascade=$PORT_CASCADE"
  echo "  Локальные SOCKS5: WARP=127.0.0.1:$WARP_SOCKS_PORT  cascade=127.0.0.1:$CASCADE_SOCKS_PORT"
  echo "  Пользователи: direct=$(route_count direct)  warp=$(route_count warp)  cascade=$(route_count cascade)"
  echo
  echo "  Слушают экземпляры hysteria:"
  ss -lunp 2>/dev/null | grep -i hysteria | sed 's/^/    /' || echo "    (ничего)"
  echo
  if [ "$WARP_ENABLED" = "yes" ]; then
    if warp_socks_alive; then
      echo -e "  WARP: ${GRN}включён${R}, SOCKS5 отвечает"
    else
      echo -e "  WARP: ${RED}включён, но SOCKS5 не отвечает — маршрут warp недоступен (fail-closed)${R}"
    fi
  else
    echo "  WARP: выключен/не настроен"
  fi
  if cascade_configured; then
    echo "  Каскад: $CASCADE_MODE -> ${CASCADE_UPSTREAM_MASK:-?}  (egress ${CASCADE_EGRESS_IP:-?})"
  else
    echo "  Каскад: не настроен"
  fi
  line
}

# ----------------------------------------------------------------------------
#  Самопроверка (selftest)
# ----------------------------------------------------------------------------
selftest(){
  local fail=0 n=0
  res(){ n=$((n + 1)); if [ "$1" = "PASS" ]; then ok "[$n] $2"; else err "[$n] $2"; fail=1; fi; }
  skip(){ n=$((n + 1)); echo -e "  ${YEL}[$n] SKIP: $1${R}"; }
  load_state
  echo
  line; echo -e "  ${B}SELFTEST hy2-manager${R}"; line

  # 1. bash -n
  if bash -n "$SELF_PATH" 2>/tmp/hy2-st-bashn; then res PASS "bash -n (синтаксис скрипта)"
  else res FAIL "bash -n: $(cat /tmp/hy2-st-bashn)"; fi
  rm -f /tmp/hy2-st-bashn

  # 2. wgcf fields: TAB parsing must preserve spaces inside the Address list
  local test_priv test_peer test_addr test_ep
  IFS=$'\t' read -r test_priv test_peer test_addr test_ep < <(
    printf 'private\tpublic\t172.16.0.2/32, 2606:4700::1/128\t162.159.192.1:2408\n'
  )
  if [ "$test_priv" = "private" ] && [ "$test_peer" = "public" ] \
     && [ "$test_addr" = "172.16.0.2/32, 2606:4700::1/128" ] \
     && [ "$test_ep" = "162.159.192.1:2408" ]; then
    res PASS "wgcf: список Address не сдвигает IPv4 endpoint"
  else
    res FAIL "wgcf: неверное разбиение полей профиля"
  fi

  # 3. shellcheck (если установлен)
  if command -v shellcheck >/dev/null 2>&1; then
    if shellcheck -S warning "$SELF_PATH" >/tmp/hy2-st-sc 2>&1; then
      res PASS "shellcheck (уровень warning)"
    else
      res FAIL "shellcheck: $(head -c 400 /tmp/hy2-st-sc)"
    fi
    rm -f /tmp/hy2-st-sc
  else
    skip "shellcheck не установлен (apt install shellcheck)"
  fi

  # 3. извлечение hy2.py ровно так, как это делает установщик
  local tdir; tdir=$(mktemp -d)
  if extract_py "$tdir/hy2.py" >/tmp/hy2-st-ex 2>&1; then
    if head -n1 "$tdir/hy2.py" | grep -q '^cat <<'; then
      res FAIL "extract_py: в hy2.py попал открыватель heredoc"
    elif grep -q '^HY2PY_EOF$' "$tdir/hy2.py"; then
      res FAIL "extract_py: в hy2.py попал терминатор heredoc"
    else
      res PASS "extract_py: hy2.py чистый и проходит py_compile"
    fi
  else
    res FAIL "extract_py: $(tail -n2 /tmp/hy2-st-ex | tr '\n' ' ')"
  fi
  rm -f /tmp/hy2-st-ex

  # 4. argv-гигиена: флаг с паролем SOCKS5 не существует, пароль только через env
  local s5flag; s5flag='--socks5-pa''ss'
  if ! grep -v '^[[:space:]]*#' "$SELF_PATH" | grep -qF -- "$s5flag" \
     && ! grep -Eq '"socks5_pass"(,|\))' "$tdir/hy2.py" \
     && grep -q 'socks5_pass_env' "$tdir/hy2.py"; then
    res PASS "argv-гигиена: пароль SOCKS5 не передаётся через argv/ps"
  else
    res FAIL "argv-гигиена: найден флаг $s5flag или socks5_pass"
  fi

  # 5-9. парсер URI (юнит-тесты python): корректные, некорректные, urlencoded,
  #      IPv6, порт 0, gecko, пара obfs, b64reserved, gen_* конфиги, fail-closed
  if py selftest > /tmp/hy2-st-py 2>&1; then
    res PASS "парсер+генераторы ($(grep -o 'PASS=[0-9]*' /tmp/hy2-st-py | head -n1))"
  else
    res FAIL "парсер/генераторы: $(cat /tmp/hy2-st-py)"
  fi
  rm -f /tmp/hy2-st-py

  # 10. hostport: IPv6 в формате [IPv6]:порт
  if [ "$(py hostport "2001:0db8::1" 443 2>/dev/null)" = "[2001:db8::1]:443" ]; then
    res PASS "hostport: IPv6 -> [2001:db8::1]:443"
  else
    res FAIL "hostport: неверный формат IPv6"
  fi

  # 11. проверка занятости портов (реальный слушающий TCP-порт)
  if command -v ss >/dev/null 2>&1 || [ -r /proc/net/tcp ]; then
    local tport bpid
    tport=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
    python3 -c "import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('127.0.0.1',$tport)); s.listen(1); time.sleep(8)" &
    bpid=$!
    sleep 0.7
    # предварительная проба: видит ли вообще эта среда слушающие сокеты
    local seen=0 hex
    ss -ltnH 2>/dev/null | grep -q ":$tport\$" && seen=1
    if [ "$seen" = 0 ] && [ -s /proc/net/tcp ]; then
      hex=$(printf '%04X' "$tport")
      if awk -v h=":$hex" 'index($2,h)==length($2)-length(h)+1 {f=1} END{exit f?0:1}' /proc/net/tcp 2>/dev/null; then
        seen=1
      fi
    fi
    if [ "$seen" = 0 ]; then
      # слушатель поднят (tcp_alive прошёл бы), но ни ss, ни /proc его не видят
      kill "$bpid" 2>/dev/null || true
      wait "$bpid" 2>/dev/null || true
      skip "port_busy_tcp (среда не позволяет наблюдать порты: WSL1/ограниченный контейнер)"
    elif port_busy_tcp "$tport"; then
      res PASS "port_busy_tcp: занятый порт $tport определён"
    elif ! tcp_alive 127.0.0.1 "$tport"; then
      # слушатель даже не поднялся — проверять нечего
      skip "port_busy_tcp (не удалось поднять слушатель в этой среде)"
    else
      res FAIL "port_busy_tcp: не видит занятый порт $tport"
    fi
    kill "$bpid" 2>/dev/null || true
    wait "$bpid" 2>/dev/null || true
  else
    skip "port_busy_tcp (ss не установлен)"
  fi

  # 12. генерация конфигов в песочнице
  if [ -d "$USERS_DIR" ] && py genserver --out "$tdir/srv.json" \
      --listen_port 44443 --tls_cert /dev/null --tls_key /dev/null \
      --users_dir "$USERS_DIR" --route direct >/dev/null 2>&1; then
    if py checkjson "$tdir/srv.json" >/dev/null 2>&1; then
      res PASS "генерация серверного конфига + валидация JSON"
    else
      res FAIL "сгенерированный конфиг не является корректным JSON"
    fi
  else
    skip "генерация серверного конфига (нет $USERS_DIR)"
  fi

  # 13. валидация живых конфигов
  if ls "$BASE"/*.json >/dev/null 2>&1; then
    if py checkjson "$BASE"/*.json >/dev/null 2>&1; then
      res PASS "живые конфиги — корректный JSON"
    else
      res FAIL "живые конфиги содержат ошибки JSON"
    fi
  else
    skip "живых конфигов ещё нет"
  fi

  # 14. права доступа: конфиги читает hysteria, секреты — нет
  if id -u "$HY_USER" >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
    if verify_service_read_access >/tmp/hy2-st-perm 2>&1; then
      res PASS "права доступа (проверка от имени $HY_USER)"
    else
      res FAIL "права доступа: $(tail -n1 /tmp/hy2-st-perm)"
    fi
    rm -f /tmp/hy2-st-perm
  else
    skip "права доступа (нет пользователя $HY_USER или runuser)"
  fi

  # 15. systemd-зависимости в юнитах (Requires/BindsTo/wait-socks)
  if [ -f "$UNIT_DIR/hy2-warp.service" ] && [ -f "$UNIT_DIR/hy2-cascade.service" ]; then
    if grep -q '^Requires=xray-warp.service' "$UNIT_DIR/hy2-warp.service" \
       && grep -q '^BindsTo=xray-warp.service' "$UNIT_DIR/hy2-warp.service" \
       && grep -q '^Requires=hy2-upstream.service' "$UNIT_DIR/hy2-cascade.service" \
       && grep -q '^BindsTo=hy2-upstream.service' "$UNIT_DIR/hy2-cascade.service" \
       && grep -q 'wait-socks' "$UNIT_DIR/hy2-cascade.service"; then
      res PASS "systemd-зависимости: Requires/BindsTo/wait-socks на месте"
    else
      res FAIL "systemd-зависимости не настроены (Requires/BindsTo/wait-socks)"
    fi
  else
    skip "systemd-зависимости (юниты не установлены)"
  fi

  # 16. systemd-службы
  local missing="" svc
  for svc in hy2-direct hy2-warp hy2-cascade hy2-upstream xray-warp; do
    systemctl cat "$svc" >/dev/null 2>&1 || missing="$missing $svc"
  done
  if [ -z "$missing" ]; then
    res PASS "все 5 systemd-юнитов установлены"
  else
    skip "нет юнитов:$missing (запусти install / WARP / каскад)"
  fi

  # 9. WARP через локальный SOCKS5 (настоящий trace)
  if [ "$WARP_ENABLED" = "yes" ] && warp_socks_alive; then
    if warp_trace_verify >/tmp/hy2-st-warp 2>&1; then
      res PASS "WARP: warp=on и egress IP != IP VPS ($(grep -o 'ip=[0-9a-fA-F.:]*' /tmp/hy2-st-warp | head -n1))"
    else
      res FAIL "WARP: $(tail -n1 /tmp/hy2-st-warp)"
    fi
    rm -f /tmp/hy2-st-warp
  else
    skip "WARP выключен или SOCKS5 не отвечает"
  fi

  # 10. каскад через upstream SOCKS5
  if cascade_configured && tcp_alive 127.0.0.1 "$CASCADE_SOCKS_PORT"; then
    if cascade_check_egress >/tmp/hy2-st-casc 2>&1; then
      res PASS "каскад: egress через upstream работает"
    else
      res FAIL "каскад: $(tail -n1 /tmp/hy2-st-casc)"
    fi
    rm -f /tmp/hy2-st-casc
  else
    skip "каскад не настроен или upstream не отвечает"
  fi

  # 11. реальный пользовательский трафик по каждому маршруту
  local r
  for r in direct warp cascade; do
    local u_first
    u_first=$(route_users "$r" | head -n1)
    if [ -z "$u_first" ] || ! route_active_ok "$r" || ! systemctl is-active --quiet "hy2-$r" 2>/dev/null; then
      skip "маршрут $r: нет пользователей или экземпляр не запущен"
    elif check_route "$r"; then
      res PASS "маршрут $r: egress соответствует ожиданию (реальный клиент)"
    else
      res FAIL "маршрут $r: проверка пользовательским трафиком не прошла"
    fi
  done

  # 12. поведение при отключении WARP / upstream (failover), опционально
  if [ "${1:-}" = "--failover" ]; then
    if systemctl is-active --quiet xray-warp 2>/dev/null && systemctl is-active --quiet hy2-warp 2>/dev/null; then
      systemctl stop xray-warp
      sleep 4
      if systemctl is-active --quiet hy2-warp; then
        res FAIL "failover: hy2-warp продолжает работать при мёртвом xray-warp"
        systemctl start xray-warp
      else
        systemctl start xray-warp
        if wait_for_tcp 127.0.0.1 "$WARP_SOCKS_PORT" 40 && sleep 3 \
           && systemctl is-active --quiet hy2-warp; then
          res PASS "failover WARP: остановка xray-warp остановила hy2-warp; восстановление возвращает обе"
        else
          res FAIL "failover WARP: hy2-warp не восстановился после возврата xray-warp (systemctl restart hy2-warp)"
        fi
      fi
    else
      skip "failover WARP (xray-warp/hy2-warp не активны)"
    fi
    if systemctl is-active --quiet hy2-upstream 2>/dev/null && systemctl is-active --quiet hy2-cascade 2>/dev/null; then
      systemctl stop hy2-upstream
      sleep 4
      if systemctl is-active --quiet hy2-cascade; then
        res FAIL "failover: hy2-cascade продолжает работать при мёртвом upstream"
        systemctl start hy2-upstream
      else
        systemctl start hy2-upstream
        if wait_for_tcp 127.0.0.1 "$CASCADE_SOCKS_PORT" 40 && sleep 3 \
           && systemctl is-active --quiet hy2-cascade; then
          res PASS "failover каскада: остановка upstream остановила cascade; восстановление возвращает обе"
        else
          res FAIL "failover каскада: hy2-cascade не восстановился (systemctl restart hy2-cascade)"
        fi
      fi
    else
      skip "failover каскада (upstream/cascade не активны)"
    fi
  else
    skip "failover-тест (запусти: hy2-manager selftest --failover)"
  fi

  rm -rf "${tdir:-}"
  line
  if [ "$fail" -eq 0 ]; then
    ok "SELFTEST: ошибок нет (skip = пункты, требующие настройки/сети)"
  else
    err "SELFTEST: есть ошибки — исправь перед эксплуатацией"
  fi
  return "$fail"
}

bootcheck(){
  require_root
  load_state
  echo "  Проверка автозапуска после перезагрузки:"
  local svc ok_all=0
  for svc in hy2-direct hy2-warp hy2-cascade hy2-upstream xray-warp; do
    systemctl cat "$svc" >/dev/null 2>&1 || continue
    if [ "$(route_count "${svc#hy2-}")" -gt 0 ] || [ "$svc" = "xray-warp" ]; then
      if systemctl is-enabled "$svc" >/dev/null 2>&1; then
        ok "  $svc: enabled"
      else
        warn "  $svc: НЕ enabled — после ребута не стартует"
        ok_all=1
      fi
    fi
  done
  systemctl list-timers certbot.timer --no-pager 2>/dev/null | grep -q certbot.timer \
    && ok "  certbot.timer: активен" || echo "  certbot.timer: нет/не нужен (selfsigned)"
  [ -f /etc/sysctl.d/99-hysteria.conf ] && ok "  sysctl: 99-hysteria.conf на месте"
  return "$ok_all"
}


# ----------------------------------------------------------------------------
#  Меню
# ----------------------------------------------------------------------------
menu_users_list(){
  if [ -z "$(users_list)" ]; then
    echo "  (пока никого)"
    return 0
  fi
  printf "  %-18s %-9s %-20s %s\n" "ИМЯ" "МАРШРУТ" "СОЗДАН" "ПАРОЛЬ"
  local u
  while IFS= read -r u; do
    printf "  %-18s %-9s %-20s %s\n" "$u" "$(user_route "$u")" "$(user_created "$u")" "********"
  done < <(users_list)
  echo "  (пароли скрыты — полный ключ выдаётся через меню 5)"
}

menu_user_add(){
  local n r rt
  read -r -p "  Имя пользователя: " n || return 0
  [ -z "$n" ] && return 0
  echo "  Маршрут: 1) direct  2) warp (Cloudflare WARP)  3) cascade"
  read -r -p "  Выбор [1]: " r || r=1
  case "${r:-1}" in
    2) rt="warp" ;;
    3) rt="cascade" ;;
    *) rt="direct" ;;
  esac
  if user_add "$n" "$rt"; then
    echo
    show_user_key "$n" || true
  fi
}

menu_user_del(){
  if pick_user "Удалить"; then
    local yn
    read -r -p "  Точно удалить '$PICKED'? [y/N]: " yn || yn=""
    if [ "${yn,,}" = "y" ]; then user_del "$PICKED" || true; else info "Отмена"; fi
  fi
}

menu_show_key(){
  if pick_user "Показать ключ"; then
    echo
    show_user_key "$PICKED" || true
  fi
}

menu_route(){
  if ! pick_user "Кого перенаправить"; then return 0; fi
  local u="$PICKED" c rt
  echo
  echo "  Пользователь: $u   (сейчас: $(user_route "$u") — $(route_desc "$(user_route "$u")"))"
  echo "  1) direct  — напрямую с этого VPS"
  echo "  2) warp    — через Cloudflare WARP"
  echo "  3) cascade — через второй сервер"
  echo "  0) отмена"
  read -r -p "  Новый маршрут: " c || return 0
  case "$c" in
    1) rt="direct" ;;
    2) rt="warp" ;;
    3) rt="cascade" ;;
    *) return 0 ;;
  esac
  user_set_route "$u" "$rt" || true
  echo
  show_user_key "$u" || true
}

pick_user(){
  local prompt="${1:-Выбери пользователя}"
  local arr=() i=1 u sel
  while IFS= read -r u; do
    [ -z "$u" ] && continue
    arr+=("$u")
  done < <(users_list)
  if [ "${#arr[@]}" -eq 0 ]; then
    warn "Пользователей нет"
    PICKED=""
    return 1
  fi
  echo
  for u in "${arr[@]}"; do
    printf "  %2d) %-20s [%s]\n" "$i" "$u" "$(user_route "$u")"
    i=$((i + 1))
  done
  echo
  read -r -p "  $prompt (номер или имя, 0 = отмена): " sel || { PICKED=""; return 1; }
  if [ -z "$sel" ]; then PICKED=""; return 1; fi
  if [[ "$sel" =~ ^[0-9]+$ ]]; then
    if [ "$sel" -eq 0 ]; then PICKED=""; return 1; fi
    if [ "$sel" -ge 1 ] && [ "$sel" -le "${#arr[@]}" ]; then
      PICKED="${arr[$((sel - 1))]}"
      return 0
    fi
    err "Неверный номер"; PICKED=""; return 1
  fi
  if user_exists "$sel"; then PICKED="$sel"; return 0; fi
  err "Нет такого пользователя: $sel"
  PICKED=""
  return 1
}

menu_warp(){
  local c yn
  while true; do
    load_state
    header
    echo -e "  ${B}CLOUDFLARE WARP (wgcf + Xray WireGuard, SOCKS5 127.0.0.1:$WARP_SOCKS_PORT)${R}"
    line
    if ! warp_bins_ok; then
      echo "  Бинарники wgcf/xray: не установлены"
    else
      echo "  Бинарники: wgcf, xray установлены; регистрация: $(warp_registered && echo есть || echo нет)"
      echo "  Флаг WARP_ENABLED=$WARP_ENABLED; пользователей warp: $(route_count warp)"
    fi
    line
    echo "  1) Установить / зарегистрировать / включить (полный цикл)"
    echo "  2) Статус + настоящая проверка (cloudflare.com/cdn-cgi/trace)"
    echo "  3) Включить (туннель из существующей регистрации)"
    echo "  4) Выключить (маршрут warp полностью остановится)"
    echo "  5) Перерегистрировать устройство (новый WARP-аккаунт)"
    echo "  6) Перезапустить туннель и hy2-warp"
    echo "  7) Логи xray-warp"
    echo "  8) Проверка реальной пользовательской ссылки маршрута warp"
    echo "  0) Назад"
    echo
    read -r -p "  Выбор: " c || return 0
    case "$c" in
      1) warp_setup || true; pause ;;
      2) warp_status || true; pause ;;
      3)
        if warp_registered; then
          if warp_apply_profile && warp_start_tunnel && warp_trace_verify; then
            WARP_ENABLED="yes"; save_state; sync_route warp || true
          else
            warn "Включение не удалось — маршрут warp остаётся остановлен (fail-closed)"
          fi
        else
          warn "Регистрации нет — запусти пункт 1"
        fi
        pause
        ;;
      4) warp_disable; pause ;;
      5)
        read -r -p "  Точно перерегистрировать (старый WARP-аккаунт будет удалён)? [y/N]: " yn || yn=""
        [ "${yn,,}" = "y" ] && warp_setup force
        pause
        ;;
      6)
        systemctl restart xray-warp && ok "xray-warp перезапущен" || warn "xray-warp не перезапустился"
        if [ "$(route_count warp)" -gt 0 ]; then
          sync_route warp || true
        fi
        pause
        ;;
      7) journalctl -u xray-warp -n 200 --no-pager || true; pause ;;
      8) check_route warp || true; pause ;;
      0|"") return 0 ;;
    esac
  done
}

menu_cascade(){
  local c yn
  while true; do
    load_state
    header
    echo -e "  ${B}КАСКАД (upstream)${R}"
    line
    if cascade_configured; then
      echo "  Upstream: $CASCADE_MODE -> ${CASCADE_UPSTREAM_MASK:-?}"
      echo "  Egress IP: ${CASCADE_EGRESS_IP:-не проверялся}; пользователей cascade: $(route_count cascade)"
    else
      echo "  Upstream: не настроен"
    fi
    line
    echo "  1) Upstream Hysteria 2 — вставить ОДНУ ссылку (основной режим)"
    echo "  2) Upstream: внешний SOCKS5 (дополнительный режим)"
    echo "  3) Статус + проверка каскада"
    echo "  4) Убрать каскад"
    echo "  5) Логи hy2-upstream"
    echo "  6) Проверка реальной пользовательской ссылки маршрута cascade"
    echo "  0) Назад"
    echo
    read -r -p "  Выбор: " c || return 0
    case "$c" in
      1) cascade_setup_hy2 || true; pause ;;
      2) cascade_setup_socks5 || true; pause ;;
      3) cascade_status || true; pause ;;
      4)
        read -r -p "  Убрать каскад? [y/N]: " yn || yn=""
        [ "${yn,,}" = "y" ] && cascade_remove
        pause
        ;;
      5) journalctl -u hy2-upstream -n 200 --no-pager || true; pause ;;
      6) check_route cascade || true; pause ;;
      0|"") return 0 ;;
    esac
  done
}

menu_logs(){
  local c
  echo "  1) hy2-direct  2) hy2-warp  3) hy2-cascade  4) hy2-upstream  5) xray-warp"
  read -r -p "  Чей лог? [1]: " c || c=1
  local u
  case "${c:-1}" in
    2) u=hy2-warp ;;
    3) u=hy2-cascade ;;
    4) u=hy2-upstream ;;
    5) u=xray-warp ;;
    *) u=hy2-direct ;;
  esac
  journalctl -u "$u" -n 200 --no-pager || true
}

menu_restart(){
  local svc
  for svc in xray-warp hy2-direct hy2-warp hy2-upstream hy2-cascade; do
    systemctl cat "$svc" >/dev/null 2>&1 || continue
    if systemctl is-enabled "$svc" >/dev/null 2>&1; then
      if systemctl restart "$svc" && systemctl is-active --quiet "$svc"; then
        ok "$svc: перезапущен"
      else
        warn "$svc: НЕ активен после перезапуска — journalctl -u $svc"
      fi
    fi
  done
}

main_menu(){
  require_root
  load_state
  local choice
  while true; do
    clear 2>/dev/null || true
    header
    show_status
    cat <<'MENU'
  1)  Установка и настройка
  2)  Создать пользователя
  3)  Удалить пользователя
  4)  Список пользователей
  5)  Показать ссылку и QR-код
  6)  Назначить маршрут (direct / warp / cascade)
  7)  Управление WARP
  8)  Настройка каскада
  9)  Проверка каскада
  10) Общий статус системы
  11) Проверка внешнего IP каждого маршрута
  12) Просмотр логов
  13) Перезапуск служб
  14) Обновление компонентов
  15) Резервное копирование конфигураций
  16) Восстановление конфигураций
  0)  Выход
MENU
    echo
    read -r -p "  Выбор: " choice || break
    case "$choice" in
      1)  do_install || true; pause ;;
      2)  menu_user_add || true; pause ;;
      3)  menu_user_del || true; pause ;;
      4)  menu_users_list || true; pause ;;
      5)  menu_show_key || true; pause ;;
      6)  menu_route || true; pause ;;
      7)  menu_warp ;;
      8)  menu_cascade ;;
      9)  cascade_status || true; pause ;;
      10) show_status; pause ;;
      11) check_ip_routes || true; pause ;;
      12) menu_logs || true; pause ;;
      13) menu_restart || true; pause ;;
      14) update_components || true; pause ;;
      15) do_backup || true; pause ;;
      16) do_restore || true; pause ;;
      0|q) break ;;
    esac
  done
}

# ----------------------------------------------------------------------------
#  CLI
# ----------------------------------------------------------------------------
usage(){
  cat <<'EOF'
Использование:
  hy2-manager.sh [команда]

  menu (по умолчанию) — интерактивное меню
  install             — установка/перенастройка
  user-add NAME [direct|warp|cascade]
  user-del NAME
  user-list           — список (пароли скрыты)
  password NAME       — показать пароль пользователя
  key NAME            — ссылка + QR-код пользователя
  route NAME ROUTE    — сменить маршрут
  warp-setup [force]  — установка/регистрация/включение WARP
  warp-status         — статус + проверка через cloudflare trace
  warp-on | warp-off
  cascade-setup       — интерактивно вставить ссылку upstream
  cascade-status      — статус + проверка egress каскада
  cascade-remove
  status              — общий статус
  check-route direct|warp|cascade   — проверка реальным трафиком
  check-all           — проверка всех маршрутов
  selftest [--failover] — автоматические тесты (см. README)
  bootcheck           — проверка автозапуска после перезагрузки
  logs [unit]         — логи службы
  restart             — перезапуск служб
  update              — обновление бинарников (зафиксированные версии)
  backup | restore    — резервное копирование / восстановление
EOF
}

main(){
  load_state
  local cmd="${1:-menu}"
  [ $# -gt 0 ] && shift || true
  case "$cmd" in
    menu)           require_root; main_menu ;;
    install)        do_install ;;
    update)         update_components ;;
    status)         require_root; show_status ;;
    bootcheck)      bootcheck ;;
    user-add)       require_root; [ -n "${1:-}" ] || { usage; exit 1; }; user_add "$1" "${2:-direct}" ;;
    user-del)       require_root; [ -n "${1:-}" ] || { usage; exit 1; }; user_del "$1" ;;
    user-list)      require_root; menu_users_list ;;
    password)       require_root; [ -n "${1:-}" ] || { usage; exit 1; }
                    user_exists "$1" || die "Нет пользователя $1"
                    echo "$1: $(user_pass "$1")" ;;
    key)            require_root; [ -n "${1:-}" ] || { usage; exit 1; }; show_user_key "$1" ;;
    route)          require_root; [ -n "${2:-}" ] || { usage; exit 1; }; user_set_route "$1" "$2" && show_user_key "$1" ;;
    warp-setup)     require_root; warp_setup "${1:-}" ;;
    warp-status)    require_root; warp_status ;;
    warp-on)        require_root; warp_setup ;;
    warp-off)       require_root; warp_disable ;;
    cascade-setup)  require_root; menu_cascade ;;
    cascade-status) require_root; cascade_status ;;
    cascade-remove) require_root; cascade_remove ;;
    check-route)    require_root; [ -n "${1:-}" ] || { usage; exit 1; }; check_route "$1" ;;
    check-all)      require_root; check_ip_routes ;;
    selftest)       require_root; selftest "${1:-}" ;;
    logs)           journalctl -u "${1:-hy2-direct}" -n 200 --no-pager ;;
    restart)        require_root; menu_restart ;;
    backup)         do_backup ;;
    restore)        do_restore ;;
    -h|--help|help) usage ;;
    *)              usage; exit 1 ;;
  esac
}

main "$@"


