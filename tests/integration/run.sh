#!/bin/sh
# tests/integration/run.sh - integration scenarios (opt-in, needs a Linux
# host with qemu). Unit tests never boot anything; this runner does.
#
#   ./tests/integration/run.sh              all scenarios
#   ./tests/integration/run.sh --only NAME  one scenario (substring match)
#
# Scenarios are tests/integration/scenarios/NN-*.sh. Exit codes: 0 all
# passed (skips allowed), 1 any failure. Host specifics are environment
# variables read by lib.sh (LINKD_INTEG_QEMU, LINKD_INTEG_KERNEL,
# LINKD_INTEG_BUSYBOX, ...); nothing here is tied to a particular machine.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
export LINKD_INTEG_DIR=$HERE

sel=""
if [ "${1:-}" = "--only" ]; then
  sel=${2:-}
  [ -n "$sel" ] || { echo "usage: $0 --only NAME" >&2; exit 2; }
fi

pass=0
fail=0
skip=0
for s in "${HERE}"/scenarios/*.sh; do
  [ -e "$s" ] || continue
  name=$(basename "$s")
  if [ -n "$sel" ]; then
    case "$name" in *"$sel"*) ;; *) continue ;; esac
  fi
  echo
  echo "=== $name"
  rc=0
  sh "$s" || rc=$?
  case "$rc" in
    0) pass=$((pass + 1)); echo "--- PASS $name" ;;
    2) skip=$((skip + 1)); echo "--- SKIP $name" ;;
    *) fail=$((fail + 1)); echo "--- FAIL $name" ;;
  esac
done

echo
if [ "$sel" = "" ] && [ $((pass + fail + skip)) = 0 ]; then
  echo "NO SCENARIOS FOUND" >&2
  exit 1
fi
echo "integration: ${pass} passed, ${skip} skipped, ${fail} failed"
[ "$fail" = 0 ] || exit 1
exit 0
