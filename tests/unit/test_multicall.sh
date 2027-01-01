#!/bin/sh
# linkd is a single binary that dispatches on basename(argv[0]).
# The package ships ifup/ifdown/ifquery/ifreload/linkctl as symlinks to it, so
# dispatch breaking is indistinguishable from the commands not existing.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "${HERE}/../.." && pwd)
. "${HERE}/../helpers.sh"

echo "==> test_multicall: argv[0] dispatch"

BUILD_DIR=$(ensure_built "${ROOT}")
BIN="${BUILD_DIR}/linkd"

TMPDIR=$(mktemp -d)
trap 'rm -rf "$TMPDIR"' EXIT

for l in ifup ifdown ifquery ifreload linkctl ip route; do
  ln -s "$BIN" "${TMPDIR}/${l}"
done

# ifup is a direct kernel client: with no arguments it prints usage and never
# dispatches linkd's daemon help. Prove dispatch worked and the daemon did not.
out=$("${TMPDIR}/ifup" 2>&1 || true)
case "${out}" in
  *"usage: ifup"*)              echo "PASS: ifup dispatches (usage)" ;;
  *)
    echo "FAIL: ifup via symlink did not dispatch" >&2
    printf '%s\n' "${out}" | head -5 >&2
    exit 1 ;;
esac

# ip is a direct kernel client too: bare invocation is a usage error, exit 2.
rc=0
out=$("${TMPDIR}/ip" 2>&1) || rc=$?
assert_eq "${rc}" "2" "bare ip exits 2 (usage)"
assert_contains "${out}" "usage: ip" "ip dispatches (usage)"

# bare route prints the kernel v4 table (read-only, per docs/route-command.md).
out=$("${TMPDIR}/route" 2>/dev/null || true)
assert_contains "${out}" "Kernel IP routing table" "route dispatches (kernel table)"

# linkctl is a thin shim: it takes argv[1] and must NOT dispatch on argv[0].
out=$("${TMPDIR}/linkctl" 2>&1 || true)
assert_contains "${out}" "usage:" "linkctl shows usage with no arguments"

out=$("$BIN" --help 2>&1 || true)
assert_contains "${out}" "linkd" "linkd --help"

# argv[0] dispatch probe; strings scan unsafe (linker tail-merges literals)
for c in ifdown ifquery; do
  out=$("${TMPDIR}/${c}" 2>&1 || true)
  case "${out}" in
    *"usage: ${c} "*) echo "PASS: ${c} dispatches (usage)" ;;
    *)
      echo "FAIL: ${c} via symlink did not dispatch" >&2
      printf '%s\n' "${out}" | sed -n 1,3p >&2
      exit 1 ;;
  esac
done
out=$("${TMPDIR}/ifreload" 2>&1 || true)
case "${out}" in
  *"Is linkd running?"*) echo "PASS: ifreload dispatches (daemon client)" ;;
  *)
    echo "FAIL: ifreload via symlink did not dispatch" >&2
    printf '%s\n' "${out}" | sed -n 1,3p >&2
    exit 1 ;;
esac
echo "PASS: all seven dispatch targets dispatch through the one binary"

echo "==> test_multicall done"
