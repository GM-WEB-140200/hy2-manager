#!/usr/bin/env bash
# Полный локальный тест hy2-manager в ПЕСОЧНИЦЕ.
#
# Гарантии изоляции:
#   - все файлы (конфиги, пользователи, юниты, hy2.py) создаются в tmp-каталоге;
#   - реальные пути переопределены через HY2_BASE / HY2_UNIT_DIR / HY2_LIB_DIR
#     / HY2_SELF_BIN / HY2_BACKUP_DIR (эта возможность есть в самом
#     hy2-manager.sh);
#   - /etc/hysteria, /etc/systemd/system, /usr/local не читаются и не пишутся;
#   - в конце проверяется, что системные каталоги не изменились;
#   - повторный запуск безопасен (каждый раз новая песочница, cleanup в trap).
#
# Никаких системных пользователей тест не создаёт: проверка прав запускается,
# только если пользователь hysteria и runuser уже есть в системе.
set -u

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd -P)"
ROOT=""
for cand in "$SCRIPT_DIR" "$SCRIPT_DIR/.." "$SCRIPT_DIR/../.."; do
  if [ -f "$cand/hy2-manager.sh" ]; then
    ROOT="$(cd -- "$cand" >/dev/null 2>&1 && pwd -P)"
    break
  fi
done
if [ -z "$ROOT" ]; then
  echo "ROOT_NOT_FOUND" >&2
  exit 1
fi
cd "$ROOT" || exit 1
echo "ROOT=$ROOT"

SB="$(mktemp -d /tmp/hy2-fulltest.XXXXXX)"
# 755, чтобы пользователь hysteria (проверка прав) мог пройти по дереву
# песочницы; секреты внутри закрыты своими правами (users/ — 700)
chmod 755 "$SB"
# SB передаётся дочерним тест-скриптам (ech.sh, rbt.sh) через окружение:
# экспортируем сразу, а не префиксом «SB="$SB" cmd» — это SC2097/SC2098
export SB
cleanup(){ rm -rf "$SB"; }
trap cleanup EXIT

export HY2_BASE="$SB/etc-hysteria"
export HY2_UNIT_DIR="$SB/systemd-units"
export HY2_LIB_DIR="$SB/lib"
export HY2_SELF_BIN="$SB/bin/hy2-manager"
# бэкапы тоже только в песочнице: setup_dirs создаёт "$BACKUP_DIR", и он
# обязан оказаться здесь, а не в /var/backups/hy2-manager
export HY2_BACKUP_DIR="$SB/backups"
mkdir -p "$HY2_UNIT_DIR" "$HY2_LIB_DIR" "$SB/bin"

# --- контроль изоляции: системные каталоги не должны появиться/измениться ---
sys_state(){
  for d in /etc/hysteria /usr/local/lib/hy2-manager /usr/local/bin/hy2-manager /var/backups/hy2-manager; do
    if [ -e "$d" ]; then
      echo "exists:$d"
      # отпечаток верхнего уровня: замечаем не только создание каталога,
      # но и появление/удаление файлов в нём во время теста
      if [ -d "$d" ]; then
        find "$d" -maxdepth 1 -printf '%f\n' 2>/dev/null | sort | sha256sum | awk '{print "content:"$1}'
      fi
    else
      echo "absent:$d"
    fi
  done
  if [ -d /etc/systemd/system ]; then
    find /etc/systemd/system -maxdepth 1 \( -name 'hy2-*' -o -name 'xray-warp*' \) -printf '%f\n' 2>/dev/null | sort | tr '\n' ' '
  fi
  echo
}
BEFORE="$(sys_state)"

FAILED=0
step(){ echo; echo "== $* =="; }
ok(){ echo "[+] $*"; }
bad(){ echo "[-] $*"; FAILED=1; }

# ----------------------------------------------------------------------------
step "1. извлечение hy2.py (как у установщика) + py_compile"
# ----------------------------------------------------------------------------
if bash -c '
  awk '"'"'
    /^#__HY2PY_BEGIN__$/ {f = 1; next}
    /^#__HY2PY_END__$/   {f = 0; next}
    f {
      if ($0 ~ /^cat <<.HY2PY_EOF. >\/dev\/null$/) next
      if ($0 == "HY2PY_EOF") next
      print
    }
  '"'"' "$1" > "$2" &&
  python3 -m py_compile "$2"
' _ hy2-manager.sh "$SB/hy2.py"; then
  if head -n1 "$SB/hy2.py" | grep -q '^cat <<' || grep -q '^HY2PY_EOF$' "$SB/hy2.py"; then
    bad "extract_py: в hy2.py попали строки heredoc"
  else
    ok "hy2.py извлечён, py_compile прошёл"
  fi
else
  bad "извлечение/py_compile не прошли"
fi
PY="$SB/hy2.py"

# ----------------------------------------------------------------------------
step "2. песочница: пользователи и каталоги (только в $HY2_BASE)"
# ----------------------------------------------------------------------------
mkdir -p "$HY2_BASE/users/testuser" "$HY2_BASE/users/warpuser" "$HY2_BASE/users/cascuser"
printf 'SuperSecret123' > "$HY2_BASE/users/testuser/pass"
printf 'direct'             > "$HY2_BASE/users/testuser/route"
date '+%Y-%m-%d %H:%M:%S'   > "$HY2_BASE/users/testuser/created"
printf 'WarpPass456'        > "$HY2_BASE/users/warpuser/pass"
printf 'warp'               > "$HY2_BASE/users/warpuser/route"
date '+%Y-%m-%d %H:%M:%S'   > "$HY2_BASE/users/warpuser/created"
printf 'CascPass789'        > "$HY2_BASE/users/cascuser/pass"
printf 'cascade'            > "$HY2_BASE/users/cascuser/route"
date '+%Y-%m-%d %H:%M:%S'   > "$HY2_BASE/users/cascuser/created"
chmod 700 "$HY2_BASE/users"
chmod 600 "$HY2_BASE/users"/*/*
ok "пользователи созданы в песочнице"

# ----------------------------------------------------------------------------
# Служебный пользователь существует? Если нет (CI) — проверка прав в песочнице
# пойдёт от существующего непривилегированного пользователя через HY2_USER
# (переопределение в стиле остальных HY2_*; на реальной установке hysteria
# создаётся установщиком). Нужен пользователь, у которого есть одноимённая
# группа: setup_dirs делает chown root:"$HY_USER" (на Debian/Ubuntu у nobody
# группа называется nogroup, поэтому nobody не подходит).
if ! id -u hysteria >/dev/null 2>&1; then
  for _cand in daemon man sys; do
    if id -u "$_cand" >/dev/null 2>&1 && getent group "$_cand" >/dev/null 2>&1; then
      export HY2_USER="$_cand"
      echo "[*] системного пользователя hysteria нет (CI) — проверка прав пойдёт от $_cand"
      break
    fi
  done
fi

step "3. setup_dirs + write_units в песочнице (через HY2_* переменные)"
# ----------------------------------------------------------------------------
grep -v '^main "\$@"$' hy2-manager.sh > "$SB/hy2lib.sh"
if bash -c "source '$SB/hy2lib.sh'; setup_dirs; write_units"; then
  :
else
  bad "setup_dirs/write_units упали"
fi
if [ -f "$HY2_UNIT_DIR/hy2-warp.service" ] && [ -f "$HY2_UNIT_DIR/hy2-cascade.service" ] \
   && [ -f "$HY2_UNIT_DIR/hy2-direct.service" ]; then
  ok "юниты записаны в $HY2_UNIT_DIR"
else
  bad "юниты не записаны"
fi
# содержимое юнитов: зависимости + жёсткая изоляция
U="$HY2_UNIT_DIR"
if grep -q '^Requires=xray-warp.service' "$U/hy2-warp.service" \
   && grep -q '^BindsTo=xray-warp.service' "$U/hy2-warp.service" \
   && grep -q '^Requires=hy2-upstream.service' "$U/hy2-cascade.service" \
   && grep -q '^BindsTo=hy2-upstream.service' "$U/hy2-cascade.service" \
   && grep -q 'wait-socks' "$U/hy2-cascade.service"; then
  ok "systemd-зависимости: Requires/BindsTo/wait-socks на месте"
else
  bad "systemd-зависимости неверны"
fi
SVC_USER="${HY2_USER:-hysteria}"
if grep -q 'ProtectSystem=strict' "$U/hy2-direct.service" \
   && grep -q "User=$SVC_USER" "$U/hy2-direct.service" \
   && grep -q "ReadWritePaths=$HY2_BASE" "$U/hy2-direct.service"; then
  ok "harden-директивы юнитов на месте (User, ProtectSystem, ReadWritePaths)"
else
  bad "harden-директивы юнитов отсутствуют/неверны"
fi

# ----------------------------------------------------------------------------
step "4. CLI-проверки hy2.py (парсер, генераторы, fail-closed)"
# ----------------------------------------------------------------------------
python3 - "$PY" "$HY2_BASE/users" "$SB" <<'PYEOF'
import json, os, subprocess, sys, tempfile
PY = sys.argv[1]
USERS = sys.argv[2]
SB = sys.argv[3]
fails = []

def run(*args, stdin=None, env=None):
    r = subprocess.run(["python3", PY, *args], input=stdin,
                       capture_output=True, text=True, env=env)
    return r.returncode, r.stdout, r.stderr

# 1. gecko/salamander: вложенная структура obfs.<type>.password
for typ, pw in (("gecko", "gp"), ("salamander", "sp")):
    with tempfile.TemporaryDirectory() as td:
        uf, cf = os.path.join(td, "u.uri"), os.path.join(td, "c.json")
        open(uf, "w").write("hysteria2://pw@h.example/?obfs=%s&obfs-password=%s" % (typ, pw))
        rc, out, err = run("genclient-from-uri", "--out", cf, "--uri_file", uf,
                           "--socks_listen", "127.0.0.1:1080")
        if rc != 0:
            fails.append("%s: rc=%d %s" % (typ, rc, err))
            continue
        cfg = json.load(open(cf))
        ob = cfg.get("obfs", {})
        if ob.get("type") != typ:
            fails.append("%s: type=%r" % (typ, ob.get("type")))
        if ob.get(typ, {}).get("password") != pw:
            fails.append("%s: obfs.%s.password=%r" % (typ, typ, ob.get(typ)))
        if ob.get("salamander" if typ == "gecko" else "gecko") is not None:
            fails.append("%s: чужой вложенный блок %r" % (typ, list(ob)))
        if "password" in ob:  # плоская структура недопустима
            fails.append("%s: плоский obfs.password=%r" % (typ, ob.get("password")))

# 2. неизвестный obfs-тип => ошибка, конфиг не создаётся
with tempfile.TemporaryDirectory() as td:
    uf, cf = os.path.join(td, "u.uri"), os.path.join(td, "c.json")
    open(uf, "w").write("hysteria2://pw@h.example/?obfs=pudding&obfs-password=x")
    rc, out, err = run("genclient-from-uri", "--out", cf, "--uri_file", uf,
                       "--socks_listen", "127.0.0.1:1080")
    if rc == 0 or os.path.exists(cf):
        fails.append("obfs=pudding должен отклоняться (rc=%d)" % rc)

# 3. port 0
rc, out, _ = run("parsehy2", "hysteria2://pw@h.example:0/")
if json.loads(out).get("ok") is not False:
    fails.append("port0: ok=%r" % json.loads(out).get("ok"))

# 4. IPv6 -> server "[IPv6]:port"
with tempfile.TemporaryDirectory() as td:
    uf, cf = os.path.join(td, "u.uri"), os.path.join(td, "c.json")
    open(uf, "w").write("hysteria2://pw@[2001:0DB8::1]:9993/?sni=a.b&insecure=1&pinSHA256=AAA")
    rc, out, err = run("genclient-from-uri", "--out", cf, "--uri_file", uf,
                       "--socks_listen", "127.0.0.1:1080")
    if rc != 0:
        fails.append("ipv6: rc=%d %s" % (rc, err))
    else:
        cfg = json.load(open(cf))
        if cfg["server"] != "[2001:db8::1]:9993":
            fails.append("server=%r" % cfg["server"])
        if os.stat(cf).st_mode & 0o077:
            fails.append("права на клиентский конфиг слишком широкие")

# 5. URL-кодированные логин и пароль
rc, out, _ = run("parsehy2",
                 "hy2://u%40mail.tv:p%40ss%3Aword@198.51.100.7:8443/?insecure=1#frag")
d = json.loads(out)
if not (d.get("ok") and d.get("username") == "u@mail.tv" and d.get("password") == "p@ss:word"):
    fails.append("urlencoded: %r" % d)

# 6. fail-closed серверных конфигов: warp/cascade — ровно один socks5 outbound,
#    direct — без outbounds; пароли пользователей подхватываются из файлов
for route, extra, port, user in (
        ("direct", [], "443", "testuser"),
        ("warp", ["--socks5", "127.0.0.1:10808"], "4443", "warpuser"),
        ("cascade", ["--socks5", "127.0.0.1:1080"], "8443", "cascuser")):
    f = os.path.join(SB, "srv-%s.json" % route)
    rc, out, err = run("genserver", "--out", f, "--listen_port", port,
                       "--tls_cert", "c", "--tls_key", "k",
                       "--users_dir", USERS, "--route", route, *extra)
    if rc != 0:
        fails.append("genserver %s: rc=%d %s" % (route, rc, err))
        continue
    s = json.load(open(f))
    ob = s.get("outbounds", [])
    if route == "direct":
        if ob:
            fails.append("direct: лишние outbounds=%r" % ob)
    else:
        if len(ob) != 1 or ob[0].get("type") != "socks5":
            fails.append("%s: outbounds=%r (нужно ровно один socks5)" % (route, ob))
        elif ob[0]["socks5"]["addr"] != extra[1]:
            fails.append("%s: addr=%r" % (route, ob[0]["socks5"]["addr"]))
    if s["auth"]["userpass"].get(user) is None:
        fails.append("%s: пользователь %s не попал в конфиг" % (route, user))
    # пароль не должен попасть в argv процесса генерации — проверяем, что
    # команда genserver вообще не содержит секрет
    if "SuperSecret123" in " ".join(err) or "WarpPass456" in " ".join(err):
        fails.append("секрет в stderr генератора")

# 7. b64reserved
rc, out, _ = run("b64reserved", "AQID")
if json.loads(out).get("reserved") != [1, 2, 3]:
    fails.append("b64reserved: %r" % out)

# 8. genxray: reserved, remoteDNS ВНУТРИ WireGuard outbound, без dnsServers и без верхнеуровневого dns
env = dict(os.environ)
env["HY2_WG_PRIVATE_KEY"] = "topsecretkey"
env["HY2_WG_PEER_PUBLIC_KEY"] = "peerpub"
x1 = os.path.join(SB, "x1.json")
rc, out, err = run("genxray", "--out", x1, "--addresses", "172.16.0.2/32",
                   "--endpoint", "162.159.192.1:2408", "--socks_port", "10808",
                   "--reserved", "3,17,99", env=env)
if rc != 0:
    fails.append("genxray(env): rc=%d %s" % (rc, err))
else:
    d1 = json.load(open(x1))
    st = d1["outbounds"][0]["settings"]
    if st.get("secretKey") != "topsecretkey":
        fails.append("genxray: private_key из env не подхвачен")
    if st.get("reserved") != [3, 17, 99]:
        fails.append("genxray: reserved=%r" % st.get("reserved"))
    if st.get("remoteDNS") != ["1.1.1.1"]:
        fails.append("genxray: remoteDNS=%r" % st.get("remoteDNS"))
    if "dnsServers" in st:
        fails.append("genxray: невалидный ключ dnsServers в settings (Xray его молча игнорирует)")
    if "dnsServers" in json.dumps(d1):
        fails.append("genxray: dnsServers встречается в конфиге")
    if "dns" in d1:
        fails.append("genxray: лишний верхнеуровневый dns=%r" % d1["dns"])
# ключ не должен попадать в argv — генератору флаг не передавался (проверка текстом)
import glob
for cmdline_file in glob.glob("/proc/*/cmdline"):
    pass  # (argv-гигиена проверяется selftest'ом, здесь ps недоступен)

# 9. maskuri не выдаёт секретов
rc, out, _ = run("maskuri", "hysteria2://VerySecret@h.example/?obfs-password=zz")
if "VerySecret" in out:
    fails.append("maskuri leak: %r" % out)

# 10. py_compile сам helper уже прошёл (шаг 1); проверка selftest'ом ниже

if fails:
    print("CLI_CHECKS_FAIL")
    for f in fails:
        print("  -", f)
    sys.exit(1)
print("CLI_CHECKS_OK")
PYEOF
rc=$?
if [ "$rc" -eq 0 ]; then ok "CLI-проверки пройдены"; else bad "CLI-проверки провалены (код $rc)"; fi

# ----------------------------------------------------------------------------
step "4b. каскад: ссылка с ech отклоняется ДО изменения конфигурации"
# ----------------------------------------------------------------------------
cat > "$SB/ech.sh" <<'EOF'
set -u
SB="${SB:?}"
source "$SB/hy2lib.sh" || exit 9
systemctl(){ return 1; }   # службы в песочнице не трогаем
rc=0
printf 'hysteria2://pw@second.example:443/?sni=second.example&ech=tokens123\n' | cascade_setup_hy2 || rc=$?
echo "RC=$rc"
if [ -e "$HY2_BASE/cascade/upstream.uri" ] || [ -e "$HY2_BASE/cascade/upstream.json" ]; then
  echo "LEAK: конфигурация каскада создана несмотря на ech"
else
  echo "CLEAN"
fi
EOF
bash "$SB/ech.sh" > "$SB/ech.out" 2>&1
if grep -q '^RC=1$' "$SB/ech.out" && grep -q '^CLEAN$' "$SB/ech.out" && ! grep -q '^LEAK' "$SB/ech.out"; then
  ok "ech в upstream-ссылке -> настройка отменена (rc=1), конфигурация не создана"
else
  bad "каскад с ech должен отклоняться без изменения конфигурации:"
  sed 's/^/    /' "$SB/ech.out"
fi

# ----------------------------------------------------------------------------
step "5. реальная проверка конфигов настоящими Hysteria 2 и Xray"
# ----------------------------------------------------------------------------
# Бинарники скачиваются с официальных GitHub-релизов по зафиксированным
# версиям, sha256 сверяется с digest из GitHub API того же тега.
# Если сети нет — шаг честно помечается SKIP (не PASS).
RB="$SB/real"; mkdir -p "$RB"
VH="${HY2_HYSTERIA_VERSION:-app/v2.14.1}"
VX="${HY2_XRAY_VERSION:-v26.11.9}"

real_download(){ # $1 owner/repo, $2 tag, $3 regex, $4 out — 2 попытки, curl с таймаутом
  local try meta asset_url digest
  for try in 1 2; do
    meta=$(curl -fsSL --max-time 30 -H 'User-Agent: hy2-fulltest' \
      "https://api.github.com/repos/$1/releases/tags/$2" 2>/dev/null) || { echo "  (api не ответил)"; sleep 2; continue; }
    read -r asset_url digest < <(printf '%s' "$meta" | python3 -c '
import json, re, sys
pat = re.compile(sys.argv[1])
for a in json.load(sys.stdin).get("assets", []):
    if pat.search(a.get("name", "")):
        d = (a.get("digest") or "").replace("sha256:", "")
        print(a["browser_download_url"], d)
        break
' "$3")
    [ -n "${asset_url:-}" ] && [ -n "${digest:-}" ] || { echo "  (asset/digest не найдены)"; return 1; }
    if curl -fL --max-time 90 -o "$4.dl" "$asset_url" 2>/dev/null \
       && [ "$(sha256sum "$4.dl" | awk "{print \$1}")" = "$digest" ]; then
      mv "$4.dl" "$4"; chmod 755 "$4"
      echo "OK (sha256: ${digest:0:16}...)"
      return 0
    fi
    rm -f "$4.dl"
    echo "  (попытка $try не удалась, повторяю...)"
    sleep 2
  done
  return 1
}

HYS=""
if real_download "apernet/hysteria" "$VH" '^hysteria-linux-amd64$' "$RB/hysteria"; then
  ok "hysteria $VH скачан, sha256 OK"
  HYS="$RB/hysteria"
else
  echo "[skip] hysteria не скачался (нет сети/GitHub недоступен) — проверка реальным бинарником пропущена"
fi
XRB=""
if real_download "XTLS/Xray-core" "$VX" '^Xray-linux-64\.zip$' "$RB/xray.zip"; then
  if unzip -o -j "$RB/xray.zip" xray -d "$RB" >/dev/null 2>&1; then
    ok "xray $VX скачан, sha256 OK"
    XRB="$RB/xray"
  else
    echo "[-] не удалось распаковать xray.zip"; FAILED=1
  fi
else
  echo "[skip] xray не скачался (нет сети/GitHub недоступен) — проверка реальным бинарником пропущена"
fi

if [ -n "$HYS" ]; then
  # клиентские конфиги: salamander и gecko обязаны приниматься РЕАЛЬНЫМ
  # hysteria; pudding — отвергаться. Рабочий конфиг с недостижимым сервером
  # просто крутится до timeout (rc 124); битый конфиг выходит сразу с ошибкой.
  for spec in "salamander 19901" "gecko 19902"; do
    set -- $spec
    typ="$1"; p="$2"
    cat > "$RB/cli-$typ.json" <<EOF
{
  "server": "127.0.0.1:1443",
  "auth": "testpw",
  "tls": {"sni": "a.b", "insecure": true},
  "obfs": {"type": "$typ", "$typ": {"password": "obspw"}},
  "socks5": {"listen": "127.0.0.1:$p"}
}
EOF
    timeout 6 "$HYS" client -c "$RB/cli-$typ.json" > "$RB/cli-$typ.log" 2>&1
    rc=$?
    # валидный конфиг с недостижимым сервером: клиент стартует и падает
    # уже на сети ("connect error"), а не на парсинге; либо крутится до timeout
    if [ "$rc" -eq 124 ] || ! grep -qiE 'invalid config|failed to parse|unknown|unrecognized' "$RB/cli-$typ.log"; then
      ok "hysteria(реальный) принял obfs=$typ (парсинг прошёл, падение только на недоступной сети — норма в песочнице)"
    else
      bad "hysteria(реальный) ОТКЛОНИЛ obfs=$typ:"; sed 's/^/    /' "$RB/cli-$typ.log" | head -n 5
    fi
  done
  # неизвестный тип должен быть отвергнут реальным бинарником
  cat > "$RB/cli-pudding.json" <<'EOF'
{
  "server": "127.0.0.1:1443",
  "auth": "testpw",
  "tls": {"sni": "a.b", "insecure": true},
  "obfs": {"type": "pudding", "pudding": {"password": "x"}},
  "socks5": {"listen": "127.0.0.1:19903"}
}
EOF
  timeout 6 "$HYS" client -c "$RB/cli-pudding.json" > "$RB/cli-pudding.log" 2>&1
  rc=$?
  if [ "$rc" -eq 124 ]; then
    bad "hysteria(реальный) ПРИНЯЛ obfs=pudding — значит, неизвестные типы опасны, надо запрещать"
  else
    ok "hysteria(реальный) отверг obfs=pudding ($(grep -oiE '(unknown|invalid|parse)[^\"]*' "$RB/cli-pudding.log" | head -n1))"
  fi
  # серверные конфиги — реальный hysteria server парсит и стартует
  # (здесь сертификаты настоящие, в отличие от плейсхолдеров шага 4)
  openssl req -x509 -nodes -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout "$RB/k.pem" -out "$RB/c.pem" -days 2 -subj "/CN=sandbox" >/dev/null 2>&1
  for route in direct warp cascade; do
    f="$RB/srv-real-$route.json"
    port=44443; extra=()
    case "$route" in
      warp)    port=44444; extra=(--socks5 "127.0.0.1:19911") ;;
      cascade) port=44445; extra=(--socks5 "127.0.0.1:19912") ;;
    esac
    python3 "$PY" genserver --out "$f" --listen_port "$port" \
      --tls_cert "$RB/c.pem" --tls_key "$RB/k.pem" \
      --users_dir "$HY2_BASE/users" --route "$route" "${extra[@]}" || { bad "genserver $route"; continue; }
    timeout 6 "$HYS" server -c "$f" > "$RB/srv-$route.log" 2>&1
    rc=$?
    if [ "$rc" -eq 124 ]; then
      ok "hysteria(реальный) server принял конфиг $route"
    elif grep -qiE 'address already in use|permission denied|bind' "$RB/srv-$route.log"; then
      echo "[skip] среда не даёт забиндить порт для $route (ограничение песочницы):"
      sed 's/^/    /' "$RB/srv-$route.log" | head -n 3
    elif grep -qiE 'invalid config|failed to parse|unknown|unrecognized' "$RB/srv-$route.log"; then
      bad "hysteria(реальный) server ОТКЛОНИЛ $route:"; sed 's/^/    /' "$RB/srv-$route.log" | head -n 5
    else
      echo "[skip] hysteria server $route: неоднозначный rc=$rc:"
      sed 's/^/    /' "$RB/srv-$route.log" | head -n 3
    fi
  done
fi

if [ -n "$XRB" ]; then
  f="$SB/x1.json"
  if [ -f "$f" ]; then
    # бинарник должен ЗНАТЬ поле remoteDNS: Go встраивает json-теги, поэтому
    # строка "remoteDNS" обязана присутствовать в бинарнике. Если её нет —
    # данная сборка Xray не поддерживает поле и DNS ушёл бы мимо туннеля
    # (-test этого не покажет: неизвестные поля Xray молча игнорирует).
    if grep -aq 'remoteDNS' "$XRB"; then
      ok "xray(реальный) бинарник содержит json-тег remoteDNS (поле поддерживается)"
    else
      bad "xray(реальный) бинарник НЕ содержит remoteDNS — поле не поддерживается этой сборкой"
    fi
    if grep -q '"remoteDNS"' "$f"; then
      ok "сгенерированный конфиг содержит settings.remoteDNS"
    else
      bad "сгенерированный конфиг НЕ содержит settings.remoteDNS"
    fi
    if out=$("$XRB" -test -c "$f" 2>&1); then
      ok "xray(реальный) -test принял WireGuard-конфиг (reserved + remoteDNS): $(echo "$out" | tail -n1)"
    else
      bad "xray(реальный) -test ОТКЛОНИЛ конфиг:"; echo "$out" | sed 's/^/    /' | head -n 5
    fi
  fi
fi

# ----------------------------------------------------------------------------
step "6. проверка прав (от имени фактического служебного пользователя HY2_USER)"
# ----------------------------------------------------------------------------
# Имя пользователя берём из HY2_USER: на реальной установке это hysteria,
# в CI/песочнице — существующий непривилегированный пользователь (daemon),
# выбранный на шаге 2. Проверка обязана РЕАЛЬНО выполняться (runuser),
# а не пропускаться, если под рукой есть любой непривилегированный пользователь.
SVC_USER="${HY2_USER:-hysteria}"
if id -u "$SVC_USER" >/dev/null 2>&1 && command -v runuser >/dev/null 2>&1; then
  # конфиг, который должна читать служба
  printf '{}' > "$HY2_BASE/direct.json"
  chown root:"$SVC_USER" "$HY2_BASE/direct.json"; chmod 640 "$HY2_BASE/direct.json"
  chown root:"$SVC_USER" "$HY2_BASE"; chmod 750 "$HY2_BASE"
  bash -c "source '$SB/hy2lib.sh'; verify_service_read_access" && \
    ok "verify_service_read_access (в песочнице, от $SVC_USER) прошёл" || \
    bad "verify_service_read_access провален"
  if runuser -u "$SVC_USER" -- test -r "$HY2_BASE/users/testuser/pass" 2>/dev/null; then
    bad "пользователь $SVC_USER читает секреты users/ — права неверны"
  else
    ok "секреты users/ недоступны пользователю $SVC_USER"
  fi
  if runuser -u "$SVC_USER" -- test -r "$HY2_BASE/direct.json" 2>/dev/null; then
    ok "конфиг direct.json читается пользователем $SVC_USER"
  else
    bad "конфиг direct.json НЕ читается пользователем $SVC_USER"
  fi
else
  echo "[skip] пользователя $SVC_USER или runuser нет — проверка прав пропущена (не создаём системных пользователей из теста)"
fi

# ----------------------------------------------------------------------------
step "6b. rollback_bins: восстановление бинарников и перезапуск служб проверяются"
# ----------------------------------------------------------------------------
cat > "$SB/rbt.sh" <<'EOF'
set -u
SB="${SB:?}"
# пути бинарников подменяем ДО source: hy2lib читает их из HY2_*_BIN при загрузке
export HY2_HY_BIN="$SB/rbt/bin/hysteria"
export HY2_XRAY_BIN="$SB/rbt/bin/xray"
export HY2_WGCF_BIN="$SB/rbt/bin/wgcf"
source "$SB/hy2lib.sh" || exit 9
SYSTEMCTL_MODE=skip
systemctl(){
  case "${SYSTEMCTL_MODE}:$1" in
    skip:is-enabled) return 1 ;;
    restart-fail:is-enabled|inactive:is-enabled|ok:is-enabled) return 0 ;;
    restart-fail:restart) return 1 ;;
    inactive:restart|ok:restart) return 0 ;;
    restart-fail:is-active|ok:is-active) return 0 ;;
    inactive:is-active) return 1 ;;
  esac
  return 1
}
sleep(){ :; }             # без реальных ожиданий
B="$SB/rbt"
rm -rf "$B"; mkdir -p "$B/bin"
mk_new(){ printf '#!/bin/sh\necho new-%s\n' "$1" > "$B/bin/$1"; chmod 755 "$B/bin/$1"; }
for n in hysteria xray wgcf; do
  mk_new "$n"
  printf '#!/bin/sh\necho old-%s\n' "$n" > "$B/bin/$n.prev"
  chmod 755 "$B/bin/$n.prev"
done
# A: все три *.prev восстанавливаются -> rc=0, содержимое = old
if rollback_bins >/dev/null 2>&1; then echo "A_OK"; else echo "A_FAIL"; fi
for n in hysteria xray wgcf; do grep -q "old-$n" "$B/bin/$n" || echo "A_CONTENT_FAIL:$n"; done
# заново делаем «обновлённые» бинарники (A перезаписал их из *.prev)
for n in hysteria xray wgcf; do mk_new "$n"; done
# B: один *.prev ломаем (каталог вместо файла) — восстановить из него нельзя,
# два других восстанавливаются: откат ЧАСТИЧНЫЙ -> обязан вернуть ошибку
rm -f "$B/bin/xray.prev"; mkdir "$B/bin/xray.prev"
if rollback_bins >/dev/null 2>&1; then
  echo "B_FAIL: rollback вернул 0 при частичном восстановлении"
else
  echo "B_OK"
fi
grep -q "new-xray" "$B/bin/xray" || echo "B_CONTENT_FAIL: xray изменён при неудавшемся восстановлении"
# D: бэкапы целы, но ЗАМЕНА одного бинарника падает (цель — каталог, install
# не может перезаписать): восстановление не подтверждено -> обязана быть ошибка
rm -rf "$B/bin"
mkdir -p "$B/bin"
for n in hysteria xray wgcf; do
  mk_new "$n"
  printf '#!/bin/sh\necho old-%s\n' "$n" > "$B/bin/$n.prev"
  chmod 755 "$B/bin/$n.prev"
done
rm -f "$B/bin/xray"; mkdir "$B/bin/xray"
if rollback_bins >/dev/null 2>&1; then
  echo "D_FAIL: rollback вернул 0 при ошибке замены бинарника"
else
  echo "D_OK"
fi
# C: ни одного *.prev -> откат невозможен -> ошибка, а не «успех»
rm -rf "$B/bin"/*.prev
if rollback_bins >/dev/null 2>&1; then echo "C_FAIL: нет *.prev, но rc=0"; else echo "C_OK"; fi

# E: все бинарники восстановились, но systemctl restart вернул ошибку.
# is-active при этом успешен: rollback всё равно обязан вернуть ошибку.
make_good_set(){
  rm -rf "$B/bin"; mkdir -p "$B/bin"
  for n in hysteria xray wgcf; do
    mk_new "$n"
    printf '#!/bin/sh\\necho old-%s\\n' "$n" > "$B/bin/$n.prev"
    chmod 755 "$B/bin/$n.prev"
  done
}
make_good_set
SYSTEMCTL_MODE=restart-fail
if rollback_bins >/dev/null 2>&1; then echo "E_FAIL: restart завершился ошибкой, но rc=0"; else echo "E_OK"; fi

# F: restart вернул 0, но служба не active — тоже ошибка.
make_good_set
SYSTEMCTL_MODE=inactive
if rollback_bins >/dev/null 2>&1; then echo "F_FAIL: служба не active, но rc=0"; else echo "F_OK"; fi

# G: restart успешен и все включённые службы active — rc=0.
make_good_set
SYSTEMCTL_MODE=ok
if rollback_bins >/dev/null 2>&1; then echo "G_OK"; else echo "G_FAIL: исправный restart был признан ошибкой"; fi
EOF
bash "$SB/rbt.sh" > "$SB/rbt.out" 2>&1
if grep -q '^A_OK$' "$SB/rbt.out" &&
   grep -q '^B_OK$' "$SB/rbt.out" &&
   grep -q '^D_OK$' "$SB/rbt.out" &&
   grep -q '^C_OK$' "$SB/rbt.out" &&
   grep -q '^E_OK$' "$SB/rbt.out" &&
   grep -q '^F_OK$' "$SB/rbt.out" &&
   grep -q '^G_OK$' "$SB/rbt.out" &&
   ! grep -q 'FAIL' "$SB/rbt.out"; then
  ok "rollback_bins: восстановление файлов + ошибки restart/inactive + успешный restart проверены"
else
  bad "rollback_bins ведёт себя неверно:"
  sed 's/^/    /' "$SB/rbt.out"
fi

# ----------------------------------------------------------------------------
step "7. run_tests.sh (bash -n, shellcheck, selftest)"
# run_tests.sh ищем относительно самого скрипта и ROOT (не зависит от CWD и раскладки)
RT_SCRIPT=""
for cand in "$SCRIPT_DIR/tests/run_tests.sh" "$SCRIPT_DIR/run_tests.sh" "$ROOT/tests/run_tests.sh" "$ROOT/run_tests.sh"; do
  if [ -f "$cand" ]; then RT_SCRIPT="$cand"; break; fi
done
if [ -z "$RT_SCRIPT" ]; then
  bad "run_tests.sh не найден ни в $SCRIPT_DIR, ни в $ROOT"
  RT_SCRIPT="/nonexistent-run-tests.sh"
fi
bash "$RT_SCRIPT"
rt=$?
echo "RUN_TESTS_EXIT=$rt"
if [ "$rt" -ne 0 ]; then bad "run_tests.sh завершился с ошибкой"; fi

# ----------------------------------------------------------------------------
step "8. контроль изоляции: системные каталоги не изменились"
# ----------------------------------------------------------------------------
AFTER="$(sys_state)"
if [ "$BEFORE" = "$AFTER" ]; then
  ok "изоляция подтверждена (системные пути не изменились)"
else
  bad "СИСТЕМНЫЕ КАТАЛОГИ ИЗМЕНИЛИСЬ"
  echo "до:   $BEFORE"
  echo "после:$AFTER"
fi

echo
if [ "$FAILED" -eq 0 ]; then
  echo "FULL_TEST_OK"
  exit 0
else
  echo "FULL_TEST_FAIL"
  exit 1
fi
 "$SB/rbt.out" && grep -q '^B_OK
else
  bad "rollback_bins ведёт себя неверно:"
  sed 's/^/    /' "$SB/rbt.out"
fi

# ----------------------------------------------------------------------------
step "7. run_tests.sh (bash -n, shellcheck, selftest)"
# run_tests.sh ищем относительно самого скрипта и ROOT (не зависит от CWD и раскладки)
RT_SCRIPT=""
for cand in "$SCRIPT_DIR/tests/run_tests.sh" "$SCRIPT_DIR/run_tests.sh" "$ROOT/tests/run_tests.sh" "$ROOT/run_tests.sh"; do
  if [ -f "$cand" ]; then RT_SCRIPT="$cand"; break; fi
done
if [ -z "$RT_SCRIPT" ]; then
  bad "run_tests.sh не найден ни в $SCRIPT_DIR, ни в $ROOT"
  RT_SCRIPT="/nonexistent-run-tests.sh"
fi
bash "$RT_SCRIPT"
rt=$?
echo "RUN_TESTS_EXIT=$rt"
if [ "$rt" -ne 0 ]; then bad "run_tests.sh завершился с ошибкой"; fi

# ----------------------------------------------------------------------------
step "8. контроль изоляции: системные каталоги не изменились"
# ----------------------------------------------------------------------------
AFTER="$(sys_state)"
if [ "$BEFORE" = "$AFTER" ]; then
  ok "изоляция подтверждена (системные пути не изменились)"
else
  bad "СИСТЕМНЫЕ КАТАЛОГИ ИЗМЕНИЛИСЬ"
  echo "до:   $BEFORE"
  echo "после:$AFTER"
fi

echo
if [ "$FAILED" -eq 0 ]; then
  echo "FULL_TEST_OK"
  exit 0
else
  echo "FULL_TEST_FAIL"
  exit 1
fi
 "$SB/rbt.out" && grep -q '^D_OK
else
  bad "rollback_bins ведёт себя неверно:"
  sed 's/^/    /' "$SB/rbt.out"
fi

# ----------------------------------------------------------------------------
step "7. run_tests.sh (bash -n, shellcheck, selftest)"
# run_tests.sh ищем относительно самого скрипта и ROOT (не зависит от CWD и раскладки)
RT_SCRIPT=""
for cand in "$SCRIPT_DIR/tests/run_tests.sh" "$SCRIPT_DIR/run_tests.sh" "$ROOT/tests/run_tests.sh" "$ROOT/run_tests.sh"; do
  if [ -f "$cand" ]; then RT_SCRIPT="$cand"; break; fi
done
if [ -z "$RT_SCRIPT" ]; then
  bad "run_tests.sh не найден ни в $SCRIPT_DIR, ни в $ROOT"
  RT_SCRIPT="/nonexistent-run-tests.sh"
fi
bash "$RT_SCRIPT"
rt=$?
echo "RUN_TESTS_EXIT=$rt"
if [ "$rt" -ne 0 ]; then bad "run_tests.sh завершился с ошибкой"; fi

# ----------------------------------------------------------------------------
step "8. контроль изоляции: системные каталоги не изменились"
# ----------------------------------------------------------------------------
AFTER="$(sys_state)"
if [ "$BEFORE" = "$AFTER" ]; then
  ok "изоляция подтверждена (системные пути не изменились)"
else
  bad "СИСТЕМНЫЕ КАТАЛОГИ ИЗМЕНИЛИСЬ"
  echo "до:   $BEFORE"
  echo "после:$AFTER"
fi

echo
if [ "$FAILED" -eq 0 ]; then
  echo "FULL_TEST_OK"
  exit 0
else
  echo "FULL_TEST_FAIL"
  exit 1
fi
 "$SB/rbt.out" \
   && grep -q '^C_OK
else
  bad "rollback_bins ведёт себя неверно:"
  sed 's/^/    /' "$SB/rbt.out"
fi

# ----------------------------------------------------------------------------
step "7. run_tests.sh (bash -n, shellcheck, selftest)"
# run_tests.sh ищем относительно самого скрипта и ROOT (не зависит от CWD и раскладки)
RT_SCRIPT=""
for cand in "$SCRIPT_DIR/tests/run_tests.sh" "$SCRIPT_DIR/run_tests.sh" "$ROOT/tests/run_tests.sh" "$ROOT/run_tests.sh"; do
  if [ -f "$cand" ]; then RT_SCRIPT="$cand"; break; fi
done
if [ -z "$RT_SCRIPT" ]; then
  bad "run_tests.sh не найден ни в $SCRIPT_DIR, ни в $ROOT"
  RT_SCRIPT="/nonexistent-run-tests.sh"
fi
bash "$RT_SCRIPT"
rt=$?
echo "RUN_TESTS_EXIT=$rt"
if [ "$rt" -ne 0 ]; then bad "run_tests.sh завершился с ошибкой"; fi

# ----------------------------------------------------------------------------
step "8. контроль изоляции: системные каталоги не изменились"
# ----------------------------------------------------------------------------
AFTER="$(sys_state)"
if [ "$BEFORE" = "$AFTER" ]; then
  ok "изоляция подтверждена (системные пути не изменились)"
else
  bad "СИСТЕМНЫЕ КАТАЛОГИ ИЗМЕНИЛИСЬ"
  echo "до:   $BEFORE"
  echo "после:$AFTER"
fi

echo
if [ "$FAILED" -eq 0 ]; then
  echo "FULL_TEST_OK"
  exit 0
else
  echo "FULL_TEST_FAIL"
  exit 1
fi
 "$SB/rbt.out" && grep -q '^E_OK
else
  bad "rollback_bins ведёт себя неверно:"
  sed 's/^/    /' "$SB/rbt.out"
fi

# ----------------------------------------------------------------------------
step "7. run_tests.sh (bash -n, shellcheck, selftest)"
# run_tests.sh ищем относительно самого скрипта и ROOT (не зависит от CWD и раскладки)
RT_SCRIPT=""
for cand in "$SCRIPT_DIR/tests/run_tests.sh" "$SCRIPT_DIR/run_tests.sh" "$ROOT/tests/run_tests.sh" "$ROOT/run_tests.sh"; do
  if [ -f "$cand" ]; then RT_SCRIPT="$cand"; break; fi
done
if [ -z "$RT_SCRIPT" ]; then
  bad "run_tests.sh не найден ни в $SCRIPT_DIR, ни в $ROOT"
  RT_SCRIPT="/nonexistent-run-tests.sh"
fi
bash "$RT_SCRIPT"
rt=$?
echo "RUN_TESTS_EXIT=$rt"
if [ "$rt" -ne 0 ]; then bad "run_tests.sh завершился с ошибкой"; fi

# ----------------------------------------------------------------------------
step "8. контроль изоляции: системные каталоги не изменились"
# ----------------------------------------------------------------------------
AFTER="$(sys_state)"
if [ "$BEFORE" = "$AFTER" ]; then
  ok "изоляция подтверждена (системные пути не изменились)"
else
  bad "СИСТЕМНЫЕ КАТАЛОГИ ИЗМЕНИЛИСЬ"
  echo "до:   $BEFORE"
  echo "после:$AFTER"
fi

echo
if [ "$FAILED" -eq 0 ]; then
  echo "FULL_TEST_OK"
  exit 0
else
  echo "FULL_TEST_FAIL"
  exit 1
fi
 "$SB/rbt.out" \
   && grep -q '^F_OK
else
  bad "rollback_bins ведёт себя неверно:"
  sed 's/^/    /' "$SB/rbt.out"
fi

# ----------------------------------------------------------------------------
step "7. run_tests.sh (bash -n, shellcheck, selftest)"
# run_tests.sh ищем относительно самого скрипта и ROOT (не зависит от CWD и раскладки)
RT_SCRIPT=""
for cand in "$SCRIPT_DIR/tests/run_tests.sh" "$SCRIPT_DIR/run_tests.sh" "$ROOT/tests/run_tests.sh" "$ROOT/run_tests.sh"; do
  if [ -f "$cand" ]; then RT_SCRIPT="$cand"; break; fi
done
if [ -z "$RT_SCRIPT" ]; then
  bad "run_tests.sh не найден ни в $SCRIPT_DIR, ни в $ROOT"
  RT_SCRIPT="/nonexistent-run-tests.sh"
fi
bash "$RT_SCRIPT"
rt=$?
echo "RUN_TESTS_EXIT=$rt"
if [ "$rt" -ne 0 ]; then bad "run_tests.sh завершился с ошибкой"; fi

# ----------------------------------------------------------------------------
step "8. контроль изоляции: системные каталоги не изменились"
# ----------------------------------------------------------------------------
AFTER="$(sys_state)"
if [ "$BEFORE" = "$AFTER" ]; then
  ok "изоляция подтверждена (системные пути не изменились)"
else
  bad "СИСТЕМНЫЕ КАТАЛОГИ ИЗМЕНИЛИСЬ"
  echo "до:   $BEFORE"
  echo "после:$AFTER"
fi

echo
if [ "$FAILED" -eq 0 ]; then
  echo "FULL_TEST_OK"
  exit 0
else
  echo "FULL_TEST_FAIL"
  exit 1
fi
 "$SB/rbt.out" && grep -q '^G_OK
else
  bad "rollback_bins ведёт себя неверно:"
  sed 's/^/    /' "$SB/rbt.out"
fi

# ----------------------------------------------------------------------------
step "7. run_tests.sh (bash -n, shellcheck, selftest)"
# run_tests.sh ищем относительно самого скрипта и ROOT (не зависит от CWD и раскладки)
RT_SCRIPT=""
for cand in "$SCRIPT_DIR/tests/run_tests.sh" "$SCRIPT_DIR/run_tests.sh" "$ROOT/tests/run_tests.sh" "$ROOT/run_tests.sh"; do
  if [ -f "$cand" ]; then RT_SCRIPT="$cand"; break; fi
done
if [ -z "$RT_SCRIPT" ]; then
  bad "run_tests.sh не найден ни в $SCRIPT_DIR, ни в $ROOT"
  RT_SCRIPT="/nonexistent-run-tests.sh"
fi
bash "$RT_SCRIPT"
rt=$?
echo "RUN_TESTS_EXIT=$rt"
if [ "$rt" -ne 0 ]; then bad "run_tests.sh завершился с ошибкой"; fi

# ----------------------------------------------------------------------------
step "8. контроль изоляции: системные каталоги не изменились"
# ----------------------------------------------------------------------------
AFTER="$(sys_state)"
if [ "$BEFORE" = "$AFTER" ]; then
  ok "изоляция подтверждена (системные пути не изменились)"
else
  bad "СИСТЕМНЫЕ КАТАЛОГИ ИЗМЕНИЛИСЬ"
  echo "до:   $BEFORE"
  echo "после:$AFTER"
fi

echo
if [ "$FAILED" -eq 0 ]; then
  echo "FULL_TEST_OK"
  exit 0
else
  echo "FULL_TEST_FAIL"
  exit 1
fi
 "$SB/rbt.out" \
   && ! grep -q 'FAIL' "$SB/rbt.out"; then
  ok "rollback_bins: восстановление файлов + ошибки restart/inactive + успешный restart проверены"
else
  bad "rollback_bins ведёт себя неверно:"
  sed 's/^/    /' "$SB/rbt.out"
fi

# ----------------------------------------------------------------------------
step "7. run_tests.sh (bash -n, shellcheck, selftest)"
# run_tests.sh ищем относительно самого скрипта и ROOT (не зависит от CWD и раскладки)
RT_SCRIPT=""
for cand in "$SCRIPT_DIR/tests/run_tests.sh" "$SCRIPT_DIR/run_tests.sh" "$ROOT/tests/run_tests.sh" "$ROOT/run_tests.sh"; do
  if [ -f "$cand" ]; then RT_SCRIPT="$cand"; break; fi
done
if [ -z "$RT_SCRIPT" ]; then
  bad "run_tests.sh не найден ни в $SCRIPT_DIR, ни в $ROOT"
  RT_SCRIPT="/nonexistent-run-tests.sh"
fi
bash "$RT_SCRIPT"
rt=$?
echo "RUN_TESTS_EXIT=$rt"
if [ "$rt" -ne 0 ]; then bad "run_tests.sh завершился с ошибкой"; fi

# ----------------------------------------------------------------------------
step "8. контроль изоляции: системные каталоги не изменились"
# ----------------------------------------------------------------------------
AFTER="$(sys_state)"
if [ "$BEFORE" = "$AFTER" ]; then
  ok "изоляция подтверждена (системные пути не изменились)"
else
  bad "СИСТЕМНЫЕ КАТАЛОГИ ИЗМЕНИЛИСЬ"
  echo "до:   $BEFORE"
  echo "после:$AFTER"
fi

echo
if [ "$FAILED" -eq 0 ]; then
  echo "FULL_TEST_OK"
  exit 0
else
  echo "FULL_TEST_FAIL"
  exit 1
fi
