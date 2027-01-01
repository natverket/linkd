#!/bin/sh
# Regression guards: grep-based source checks. Each grep is preceded by an
# existence assertion, so a moved file fails loudly instead of passing.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "${HERE}/../.." && pwd)
. "${HERE}/../helpers.sh"

echo "==> test_netlink: no ip shell-out, control socket shape, client half-close"

SRC="${ROOT}/src"
assert_path_exists "${SRC}" "source tree present"

# --- 1. linkd must never shell out to `ip` --------------------------------
# All kernel work goes through src/netlink/rtnl.c; a system("ip ...") adds a
# PATH dependency and async behavior.
#
# Strip the file:line prefix so comments do not count as hits.
code_hits() {
  grep -rn "$1" "${SRC}" 2>/dev/null \
    | sed 's/^[^:]*:[0-9]*://' \
    | sed 's/^[[:space:]]*//' \
    | grep -v '^//' \
    | grep -v '^\*' || true
}

if [ -n "$(code_hits 'system(.*"[^"]*ip ')" ]; then
  echo "FAIL: linkd shells out to ip:" >&2
  code_hits 'system(.*"[^"]*ip ' | head -5 >&2
  exit 1
fi
echo "PASS: no ip shell-out in linkd sources"

if [ -n "$(code_hits '/sbin/ip')" ]; then
  echo "FAIL: /sbin/ip referenced in linkd sources" >&2
  code_hits '/sbin/ip' | head -5 >&2
  exit 1
fi
echo "PASS: no /sbin/ip reference in linkd sources"

# rtnl.c must exist for guard 1 to mean anything.
assert_path_exists "${SRC}/netlink/rtnl.c" "rtnl.c present (the netlink path exists)"

# --- 2. control socket: non-blocking listener, blocking accepted fd ---------
# The listener must be SOCK_NONBLOCK so poll() can wait on it. The accepted
# fd must stay blocking: the JSON-RPC reader uses fgets, and a non-blocking fd
# turns an EAGAIN into a spurious EOF that drops a partial line.

CTL="${SRC}/ctl.c"
assert_path_exists "${CTL}" "ctl.c present"

if ! grep -q 'SOCK_NONBLOCK' "${CTL}"; then
  echo "FAIL: ctl listener is not SOCK_NONBLOCK; poll could block the loop" >&2
  exit 1
fi
echo "PASS: control listener is non-blocking"

if grep -q 'accept4(.*SOCK_NONBLOCK' "${CTL}"; then
  echo "FAIL: accepted fd is non-blocking; fgets would see EOF mid-line" >&2
  exit 1
fi
echo "PASS: accepted connection is blocking"

# --- 3. clients half-close so the reader sees end of request ----------------
CLIENT="${SRC}/cli/client.c"
assert_path_exists "${CLIENT}" "client.c present"

if ! grep -q 'shutdown(.*SHUT_WR' "${CLIENT}"; then
  echo "FAIL: client does not half-close; the reader waits for a timeout" >&2
  exit 1
fi
echo "PASS: clients half-close after writing the request"

# --- 4. method dispatch is registry-driven, not a switch --------------------
# A method must be removable by deleting its file alone, so no central switch
# lists method names in ctl.c.
if grep -q 'switch (method)' "${CTL}" || grep -q 'strcmp(method,' "${CTL}"; then
  echo "FAIL: ctl.c has a central method dispatch; methods are not deletable" >&2
  exit 1
fi
if ! grep -q 'ctl_lookup' "${CTL}"; then
  echo "FAIL: ctl.c does not dispatch through the registry" >&2
  exit 1
fi
assert_path_exists "${SRC}/ctl/registry.c" "ctl registry present"
assert_path_exists "${SRC}/ctl/reload.c" "reload method present"
echo "PASS: methods dispatch through ctl/registry, not a switch in ctl.c"

# --- family-length helper (dynamic asserts) ---------------------------------
BUILD_DIR=$(ensure_built "${ROOT}")
OBJT=$(mktemp -d)
trap 'rm -rf "${OBJT}"' EXIT
cat > "${OBJT}/test_famlen.c" <<'C'
#include <stdio.h>
#include <sys/socket.h>
#include "netlink/rtnl.h"
int main(void) {
  if (rtnl_addr_family_len(AF_INET) != 4) { puts("AF_INET len wrong"); return 1; }
  if (rtnl_addr_family_len(AF_INET6) != 16) { puts("AF_INET6 len wrong"); return 1; }
  if (rtnl_addr_family_len(AF_MPLS) != -1) { puts("AF_MPLS must be -1"); return 1; }
  if (rtnl_addr_family_len(AF_DECnet) != -1) { puts("AF_DECnet must be -1"); return 1; }
  if (rtnl_addr_family_len(AF_UNSPEC) != -1) { puts("AF_UNSPEC must be -1"); return 1; }
  puts("famlen ok");
  return 0;
}
C
if cc -I"${ROOT}/src" -I"${BUILD_DIR}/lib/.dep/include" -I"${BUILD_DIR}" \
  "${OBJT}/test_famlen.c" "${BUILD_DIR}/src/netlink/rtnl.o" \
  "${BUILD_DIR}/lib/rxi/log/src/log.o" -o "${OBJT}/test_famlen" 2>"${OBJT}/cc.err"; then
  "${OBJT}/test_famlen" >/dev/null \
    && echo "PASS: rtnl_addr_family_len maps inet/inet6, rejects foreign families" \
    || { echo "FAIL: rtnl_addr_family_len asserts" >&2; exit 1; }
else
  echo "FAIL: famlen harness compile" >&2; cat "${OBJT}/cc.err" >&2; exit 1
fi

# --- no bare family->length ternary (rtnl_addr_family_len owns the mapping) --
if grep -rn 'AF_INET[^;]*? *4 *:' "${SRC}" | grep -v 'case AF_INET' >/dev/null 2>&1; then
  echo "FAIL: bare family->length ternary returned:" >&2
  grep -rn 'AF_INET[^;]*? *4 *:' "${SRC}" >&2
  exit 1
fi
echo "PASS: no bare family->length ternary in src"

echo "==> test_netlink done"
