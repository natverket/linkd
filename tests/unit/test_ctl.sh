#!/bin/sh
# Control socket JSON-RPC (MCP-aligned): server/discover shape, reload result
# and error shapes, unknown method, CAP_NET_ADMIN peer gate. Isolation prefers
# mount+net namespaces as real root (setpriv can then drop caps); a user
# namespace still covers the protocol tests but the gate test skips.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "${HERE}/../.." && pwd)
. "${HERE}/../helpers.sh"

if [ "${LINKD_TEST_INSIDE:-0}" != 1 ]; then
  echo "==> test_ctl: control socket JSON-RPC"
fi

BUILD_DIR=$(ensure_built "${ROOT}")
BIN="${BUILD_DIR}/linkd"

T=$(mktemp -d)
trap 'rm -rf "${T}"' EXIT

mkdir -p "${T}/varrun" "${T}/nb"
cat > "${T}/interfaces" <<EOF
auto lo
iface lo
    address 127.0.0.1/8
EOF
cat > "${T}/linkd.cnf" <<EOF
config_iface ${T}/interfaces
EOF
# The copy in nb/ keeps the multicall basename "linkd" and a path the
# uid-changed peer can traverse.
cp "${BIN}" "${T}/nb/linkd"
ln -s linkd "${T}/nb/linkctl"
ln -s "${BIN}" "${T}/linkctl"

kill_daemon() {
  [ -n "${dpid:-}" ] && kill "${dpid}" 2>/dev/null || true
  wait "${dpid}" 2>/dev/null || true
  dpid=''
}

scenario() {
  sock=/var/run/linkd.sock

  if [ "${LINKD_TEST_INSIDE:-0}" = 1 ]; then
    mount --bind "${T}/varrun" /var/run
  fi
  chmod 755 "${T}" "${T}/nb" "${T}/nb/linkd"

  timeout 30 "${BIN}" --config "${T}/linkd.cnf" --resync-interval 0 \
    >"${T}/linkd.log" 2>&1 &
  dpid=$!

  i=0
  while [ ! -S "${sock}" ] && [ "${i}" -lt 100 ]; do
    sleep 0.1
    i=$((i + 1))
  done
  if [ ! -S "${sock}" ]; then
    echo "FAIL: control socket ${sock} never appeared" >&2
    cat "${T}/linkd.log" >&2
    kill_daemon
    exit 1
  fi

  # --- server/discover: MCP-aligned result, verbatim descriptor schemas ---
  out=$("${T}/linkctl" server/discover 2>&1)
  assert_contains "${out}" '"resultType":"complete"' "discover reports resultType complete"
  assert_contains "${out}" '"capabilities":{"methods":' "discover reports the methods capability"
  assert_contains "${out}" '"name":"reload"' "discover lists reload"
  assert_contains "${out}" '"title":"Reload configuration"' "discover carries the reload title"
  assert_contains "${out}" '"description"' "discover carries descriptions"
  assert_contains "${out}" '"inputSchema":{"type":"object","properties":{},"additionalProperties":false' "reload schema is a real closed object schema"
  assert_contains "${out}" 'io.modelcontextprotocol\/serverInfo' "discover carries serverInfo meta"

  # --- discover accepts _meta (declared in its schema) ---
  out=$("${T}/linkctl" server/discover '{"_meta":{"client":"test"}}' 2>&1)
  assert_contains "${out}" '"resultType":"complete"' "discover accepts a _meta object"

  # --- reload: success shape ---
  if out=$("${T}/linkctl" reload 2>&1); then
    assert_contains "${out}" '"result":{"resultType":"complete"}' "reload answers the complete result"
  else
    echo "FAIL: reload should succeed: ${out}" >&2
    kill_daemon
    exit 1
  fi

  # --- schema enforcement: reload takes no parameters ---
  if out=$("${T}/linkctl" reload '{"nope":true}' 2>&1); then
    echo "FAIL: unknown reload param must be rejected: ${out}" >&2
    kill_daemon
    exit 1
  fi
  assert_contains "${out}" '"code":-32602' "unknown reload parameter answers -32602"

  if out=$("${T}/linkctl" reload '5' 2>&1); then
    echo "FAIL: non-object params must be rejected: ${out}" >&2
    kill_daemon
    exit 1
  fi
  assert_contains "${out}" '"code":-32602' "non-object params answer -32602"

  # --- unknown method ---
  if out=$("${T}/linkctl" bogus/method 2>&1); then
    echo "FAIL: unknown method should error: ${out}" >&2
    kill_daemon
    exit 1
  fi
  assert_contains "${out}" '"code":-32601' "unknown method answers -32601"

  # --- depth guard ---
  # containers: envelope + params + N arrays
  cat > "${T}/rawrpc.c" <<EOF
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
int main(int argc, char **argv) {
  struct sockaddr_un a;
  char buf[4096];
  int fd, n;
  if (argc != 3) return 2;
  fd = socket(AF_UNIX, SOCK_STREAM, 0);
  memset(&a, 0, sizeof(a));
  a.sun_family = AF_UNIX;
  strncpy(a.sun_path, argv[1], sizeof(a.sun_path) - 1);
  if (connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0) return 1;
  n = strlen(argv[2]);
  argv[2][n++] = '\n';
  if (write(fd, argv[2], n) != n) return 1;
  shutdown(fd, SHUT_WR);
  while ((n = read(fd, buf, sizeof(buf))) > 0) fwrite(buf, 1, n, stdout);
  return 0;
}
EOF
  cc -O1 -o "${T}/rawrpc" "${T}/rawrpc.c" || { echo "FAIL: rawrpc build" >&2; kill_daemon; exit 1; }
  nest30=$(awk 'BEGIN{for(i=0;i<30;i++)o=o"[";for(i=0;i<30;i++)c=c"]";printf "%s1%s", o, c}')
  if out=$("${T}/linkctl" reload "{\"x\":${nest30}}" 2>&1); then
    echo "FAIL: 32-level line (at cap) must parse: ${out}" >&2
    kill_daemon
    exit 1
  fi
  assert_contains "${out}" '"code":-32602' "32-level line (at cap) parses and dispatches"
  nest31=$(awk 'BEGIN{for(i=0;i<31;i++)o=o"[";for(i=0;i<31;i++)c=c"]";printf "%s1%s", o, c}')
  out=$("${T}/rawrpc" "${sock}" "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"reload\",\"params\":{\"x\":${nest31}}}")
  assert_contains "${out}" '"code":-32700' "33-level line (cap+1) rejected before parse"
  nest40=$(awk 'BEGIN{for(i=0;i<40;i++)o=o"[";for(i=0;i<40;i++)c=c"]";printf "%s1%s", o, c}')
  out=$("${T}/rawrpc" "${sock}" "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"reload\",\"params\":{\"x\":${nest40}}}")
  assert_contains "${out}" '"code":-32700' "40-level line rejected before parse"
  if ! "${T}/linkctl" reload > /dev/null 2>&1; then
    echo "FAIL: daemon must survive rejected lines" >&2
    kill_daemon
    exit 1
  fi
  echo "PASS: daemon survives rejected lines (reload after depth rejects)"
  if out=$("${T}/linkctl" reload '{"x":"}}}}{{[[\" [[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[["}' 2>&1); then
    echo "FAIL: string content must not trip the depth guard: ${out}" >&2
    kill_daemon
    exit 1
  fi
  assert_contains "${out}" '"code":-32602' "string content does not trip the depth guard"

  # --- reload: error shape on a broken interfaces file ---
  # arity error on a known directive; unknown stanza options stay non-fatal
  echo '    bridge-stp' >> "${T}/interfaces"
  if "${T}/linkctl" reload >"${T}/reload.err" 2>&1; then
    echo "FAIL: reload with broken config must error" >&2
    kill_daemon
    exit 1
  fi
  assert_contains "$(cat "${T}/reload.err")" '"error"' "failed reload answers a JSON-RPC error"

  # --- peer gate: no CAP_NET_ADMIN is refused ---
  if ! command -v setpriv >/dev/null 2>&1; then
    echo "SKIP: setpriv absent, cannot drop privileges"
  elif ! setpriv --reuid 65534 --regid 65534 --clear-groups true 2>/dev/null; then
    echo "SKIP: cannot change uid in this environment"
  else
    if setpriv --reuid 65534 --regid 65534 --clear-groups \
         "${T}/nb/linkctl" server/discover >"${T}/noperm.out" 2>&1; then
      echo "FAIL: peer without CAP_NET_ADMIN was accepted" >&2
      kill_daemon
      exit 1
    fi
    if grep -q 'no CAP_NET_ADMIN' "${T}/linkd.log"; then
      echo "PASS: peer without CAP_NET_ADMIN refused and logged"
    else
      echo "FAIL: rejection not logged" >&2
      cat "${T}/noperm.out" >&2
      tail -20 "${T}/linkd.log" >&2
      kill_daemon
      exit 1
    fi
  fi

  kill_daemon
}

if [ "${LINKD_TEST_INSIDE:-0}" = 1 ]; then
  scenario
elif unshare --mount --net true 2>/dev/null; then
  LINKD_TEST_INSIDE=1 unshare --mount --net sh "$0"
elif unshare --user --map-root-user --net --mount true 2>/dev/null; then
  LINKD_TEST_INSIDE=1 unshare --user --map-root-user --net --mount sh "$0"
else
  echo "NOTE: namespaces unavailable, testing against host /var/run"
  scenario
fi

echo "==> test_ctl done"
