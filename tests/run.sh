#!/bin/sh
# tests/run.sh - run the linkd test suite.
#
#   ./tests/run.sh            unit suite (fast, never boots anything)
#   ./tests/run.sh --unit     same
#   ./tests/run.sh --integration   VM scenarios under tests/integration/
#   ./tests/run.sh --all      both
#
# linkd's own unit tests never boot a machine. Anything that needs a running
# system -- bridges, VLANs, VRFs, addressing against a real kernel, a DHCP
# client, QMP hotplug -- is an integration test under tests/integration/ and
# needs a Linux host with qemu.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)

mode=${1:-unit}
case "$mode" in
  --unit|unit) mode=unit ;;
  --integration|integration) mode=integration ;;
  --all) mode=all ;;
  *) echo "usage: $0 [--unit|--integration|--all]" >&2; exit 2 ;;
esac

fail=0
run_one() {
  echo
  echo "=== $1 ==="
  if sh "$1"; then
    echo "--- PASS $1"
  else
    echo "--- FAIL $1" >&2
    fail=1
  fi
}

if [ "$mode" = unit ] || [ "$mode" = all ]; then
  for t in "${HERE}"/unit/*.sh; do
    [ -e "$t" ] || continue
    run_one "$t"
  done
fi

if [ "$mode" = integration ] || [ "$mode" = all ]; then
  echo
  echo "=== integration"
  if sh "${HERE}/integration/run.sh"; then
    echo "--- PASS integration"
  else
    echo "--- FAIL integration" >&2
    fail=1
  fi
fi

echo
if [ "$fail" = "0" ]; then
  echo "ALL TESTS PASSED"
else
  echo "SOME TESTS FAILED" >&2
fi
exit "$fail"
