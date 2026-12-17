#!/usr/bin/env bash
# Вспомогательный раннер тестов в Linux (не входит в поставку hy2-manager).
set -u
cd "$(dirname "$0")"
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
  if shellcheck -S warning hy2-manager.sh; then echo "SHELLCHECK_OK"; else echo "SHELLCHECK_ISSUES"; fi
else
  echo "SHELLCHECK_ABSENT"
fi
echo "== selftest =="
bash hy2-manager.sh selftest
echo "SELFTEST_EXIT=$?"
