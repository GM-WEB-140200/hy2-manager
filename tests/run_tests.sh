#!/usr/bin/env bash
# Вспомогательный раннер тестов (входит в поставку, tests/run_tests.sh).
# Находит корневой hy2-manager.sh независимо от каталога запуска:
# ищет его в каталоге скрипта, выше (tests/ внутри репозитория) и ещё выше.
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
  echo "ROOT_NOT_FOUND: положи run_tests.sh рядом с hy2-manager.sh или в tests/ репозитория" >&2
  exit 1
fi
cd "$ROOT" || exit 1
echo "ROOT=$ROOT"

echo "== CRLF check =="
if grep -q $'\r' hy2-manager.sh; then
  echo "CRLF_PRESENT"
else
  echo "LF_ONLY"
fi
echo "== bash -n =="
if bash -n hy2-manager.sh; then echo "SYNTAX_OK"; else echo "SYNTAX_FAIL"; exit 1; fi
echo "== shellcheck =="
if command -v shellcheck >/dev/null 2>&1; then
  if shellcheck -S warning hy2-manager.sh tests/run_tests.sh tests/full_test.sh; then echo "SHELLCHECK_OK"; else echo "SHELLCHECK_ISSUES"; fi
else
  echo "SHELLCHECK_ABSENT"
fi
echo "== selftest =="
bash hy2-manager.sh selftest
st=$?
echo "SELFTEST_EXIT=$st"
# код selftest НЕ маскируем: ошибки самотеста = ошибка всего раннера
exit "$st"
