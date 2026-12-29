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

  # --- reload: error shape on a broken interfaces file ---
  echo 'not-a-directive x' >> "${T}/interfaces"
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
