#!/usr/bin/env bash
# Полный локальный прогон в песочнице WSL (эмуляция частей установки).
set -u
cd "$(dirname "$0")"

echo "== подготовка песочницы =="
id -u hysteria >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin hysteria
mkdir -p /etc/hysteria/users/testuser /etc/hysteria/users/warpuser
printf 'SuperSecret123' > /etc/hysteria/users/testuser/pass
printf 'direct' > /etc/hysteria/users/testuser/route
date '+%Y-%m-%d %H:%M:%S' > /etc/hysteria/users/testuser/created
printf 'WarpPass456' > /etc/hysteria/users/warpuser/pass
printf 'warp' > /etc/hysteria/users/warpuser/route
date '+%Y-%m-%d %H:%M:%S' > /etc/hysteria/users/warpuser/created
chown -R root:root /etc/hysteria
chmod 700 /etc/hysteria/users
chmod 600 /etc/hysteria/users/testuser/* /etc/hysteria/users/warpuser/*

echo "== эмуляция установки юнитов (функция write_units) =="
grep -v '^main "\$@"$' hy2-manager.sh > /tmp/hy2lib.sh
bash -c 'source /tmp/hy2lib.sh; write_units' \
  || echo "(systemctl daemon-reload недоступен без systemd — ожидаемо в WSL1)"
if [ -f /etc/systemd/system/hy2-warp.service ] && [ -f /etc/systemd/system/hy2-cascade.service ]; then
  echo "UNITS_WRITTEN"
else
  echo "UNITS_FAIL"
fi

echo "== run_tests =="
bash run_tests.sh
echo "RUN_TESTS_EXIT=$?"

echo "== CLI-проверки hy2.py =="
python3 - <<'PYEOF'
import json, subprocess, sys, tempfile, os
PY = "/usr/local/lib/hy2.py"
if not os.path.exists(PY):
    # извлекаем так же, как установщик
    subprocess.run(["bash", "-c",
                    "awk '/^#__HY2PY_BEGIN__$/{f=1;next}/^#__HY2PY_END__$/{f=0}f{"
                    "if($0 ~ /^cat <<.HY2PY_EOF. >\\/dev\\/null$/) next;"
                    "if($0 == \"HY2PY_EOF\") next; print}' "
                    "hy2-manager.sh > /tmp/hy2check.py"], check=True)
    PY = "/tmp/hy2check.py"
def run(*args, stdin=None):
    r = subprocess.run(["python3", PY, *args], input=stdin, capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr

fails = []
# 1. gecko passthrough
rc, out, _ = run("parsehy2", "hysteria2://pw@h.example/?obfs=gecko&obfs-password=gp")
d = json.loads(out)
if d.get("obfs") != "gecko": fails.append("gecko: %r" % d.get("obfs"))
# 2. port 0
rc, out, _ = run("parsehy2", "hysteria2://pw@h.example:0/")
d = json.loads(out)
if d.get("ok") is not False: fails.append("port0: ok=%r" % d.get("ok"))
# 3. IPv6 через genclient-from-uri: server = [IPv6]:port
with tempfile.TemporaryDirectory() as td:
    uf = os.path.join(td, "u.uri"); cf = os.path.join(td, "c.json")
    open(uf, "w").write("hysteria2://pw@[2001:0DB8::1]:9993/?sni=a.b&obfs=gecko&obfs-password=gp&insecure=1&pinSHA256=AAA")
    rc, out, err = run("genclient-from-uri", "--out", cf, "--uri_file", uf, "--socks_listen", "127.0.0.1:1080")
    if rc != 0: fails.append("genclient rc=%d %s" % (rc, err))
    else:
        cfg = json.load(open(cf))
        if cfg["server"] != "[2001:db8::1]:9993": fails.append("server=%r" % cfg["server"])
        if cfg["obfs"]["type"] != "gecko": fails.append("obfs=%r" % cfg["obfs"])
        if cfg["tls"].get("pinSHA256") != "AAA": fails.append("pin=%r" % cfg["tls"].get("pinSHA256"))
        if os.stat(cf).st_mode & 0o077: fails.append("perms on client cfg too open")
# 4. genserver fail-closed: warp has exactly one socks5 outbound; no socks5_pass flag
with tempfile.TemporaryDirectory() as td:
    wf = os.path.join(td, "w.json")
    rc, out, err = run("genserver", "--out", wf, "--listen_port", "4443",
                       "--tls_cert", "c", "--tls_key", "k",
                       "--users_dir", "/etc/hysteria/users", "--route", "warp",
                       "--socks5", "127.0.0.1:10808")
    if rc != 0: fails.append("genserver warp rc=%d %s" % (rc, err))
    else:
        s = json.load(open(wf))
        ob = s.get("outbounds", [])
        if len(ob) != 1 or ob[0].get("type") != "socks5" or ob[0]["socks5"]["addr"] != "127.0.0.1:10808":
            fails.append("warp outbounds=%r" % ob)
        if s["auth"]["userpass"].get("warpuser") != "WarpPass456":
            fails.append("userpass не подхвачен из файлов")
# 5. генерация всех трёх конфигов
with tempfile.TemporaryDirectory() as td:
    for route, extra, port in (("direct", [], "443"), ("warp", ["--socks5", "127.0.0.1:10808"], "4443"),
                               ("cascade", ["--socks5", "127.0.0.1:1080"], "8443")):
        f = os.path.join(td, route + ".json")
        rc, out, err = run("genserver", "--out", f, "--listen_port", port,
                           "--tls_cert", "c", "--tls_key", "k",
                           "--users_dir", "/etc/hysteria/users", "--route", route, *extra)
        if rc != 0: fails.append("genserver %s rc=%d %s" % (route, rc, err))
# 6. b64reserved CLI
rc, out, _ = run("b64reserved", "AQID")
if json.loads(out).get("reserved") != [1, 2, 3]: fails.append("b64reserved: %r" % out)
# 7. genxray с reserved и без него
with tempfile.TemporaryDirectory() as td:
    x1 = os.path.join(td, "x1.json"); x2 = os.path.join(td, "x2.json")
    run("genxray", "--out", x1, "--private_key", "k", "--addresses", "172.16.0.2/32",
        "--peer_public_key", "p", "--endpoint", "162.159.192.1:2408", "--socks_port", "10808",
        "--reserved", "3,17,99")
    d1 = json.load(open(x1))
    if d1["outbounds"][0]["settings"].get("reserved") != [3, 17, 99]:
        fails.append("xray reserved: %r" % d1["outbounds"][0]["settings"].get("reserved"))
    if d1["dns"].get("queryStrategy") != "UseIPv4": fails.append("xray dns")
    run("genxray", "--out", x2, "--private_key", "k", "--addresses", "172.16.0.2/32",
        "--peer_public_key", "p", "--endpoint", "162.159.192.1:2408", "--socks_port", "10808")
    d2 = json.load(open(x2))
    if "reserved" in d2["outbounds"][0]["settings"]: fails.append("xray reserved не должен быть без флага")
# 8. маскирование не выдаёт секретов
rc, out, _ = run("maskuri", "hysteria2://VerySecret@h.example/?obfs-password=zz")
if "VerySecret" in out or "zz" in out.split("obfs")[0]: fails.append("maskuri leak: %r" % out)

if fails:
    print("CLI_CHECKS_FAIL")
    for f in fails: print("  -", f)
    sys.exit(1)
print("CLI_CHECKS_OK")
PYEOF
echo "CLI_EXIT=$?"
