#!/bin/sh
# Runs every test file at the same time. Usage: sh tests/run_parallel.sh
cd "$(dirname "$0")/.." || exit 1
pids=""; fail=0
for f in tests/test_*.py; do python -m pytest -q -p no:cacheprovider "$f" > "$f.log" 2>&1 & pids="$pids $!"; done
for p in $pids; do wait "$p" || fail=1; done
for f in tests/test_*.py; do echo "== $f"; grep -v "^  " "$f.log" | tail -${LINES_EACH:-25}; rm -f "$f.log"; done
exit $fail
