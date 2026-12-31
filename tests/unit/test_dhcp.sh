#!/bin/sh
# `method dhcp`: command rendering, and the drop-in config fallback.
#
# PATH is pinned to an empty directory so nothing can reach a real dhcp client
# on the developer's host.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "${HERE}/../.." && pwd)
. "${HERE}/../helpers.sh"

echo "==> test_dhcp: method dhcp"

BUILD_DIR=$(ensure_built "${ROOT}")
BIN="${BUILD_DIR}/linkd"
FIXTURE="${ROOT}/tests/fixtures/dhcp-fake.sh"
assert_path_exists "${FIXTURE}" "fake dhcp client fixture present"

T=$(mktemp -d)
trap 'rm -rf "${T}"' EXIT
mkdir -p "${T}/net" "${T}/emptybin"

# swp-test created in-netns pre-start; apply runs auto stanzas with a present
# or creatable device only (ifup -a)
cat > "${T}/net/interfaces" <<EOF
auto swp-test
iface swp-test inet dhcp

auto swp-static
iface swp-static inet static
    address 10.9.9.9/24
EOF

# An empty netns isolates daemon and clients. timeout 2 is shorter than the
# 30 s mirror await deadline, so the reap must ride the SIGCHLD semaphore.
if unshare --user --map-root-user --net true 2>/dev/null; then
  in_ns() { unshare --user --map-root-user --net "$@"; }
else
  in_ns() { "$@"; }
fi

mkdir -p "${T}/bin"
ln -sf "${BIN}" "${T}/bin/ip"

run_linkd() {
  # run_linkd <config> [timeout]
  tmo=${2:-3}
  in_ns sh -c "
    ${T}/bin/ip link add swp-test type dummy
    timeout ${tmo} env PATH='${T}/emptybin' DHCP_LOG='${T}/dhcp.log' \
      '${BIN}' --config '$1' --resync-interval 0
  " >"${T}/linkd.log" 2>&1 || true
  cat "${T}/linkd.log"
}

# --- rendering --------------------------------------------------------------
cat > "${T}/render.cnf" <<EOF
config_iface ${T}/net/interfaces
dhcp_client ${FIXTURE} --dev {{interface}} --pair {{interface}}:{{interface}} --literal plain
EOF

: > "${T}/dhcp.log"
run_linkd "${T}/render.cnf" 2 >/dev/null

assert_file_contains "${T}/dhcp.log" "--dev swp-test" \
  "{{interface}} renders the interface name"
assert_file_contains "${T}/dhcp.log" "--pair swp-test:swp-test" \
  "every occurrence in one argument is substituted"
assert_file_contains "${T}/dhcp.log" "--literal plain" \
  "non-template arguments pass through"

# window 2 s: initial spawn (~0.1 s) + restart 1 (~1.1 s); restart 2 (~3.1 s)
# is out of reach, so two identical lines, one interface
n=$(wc -l < "${T}/dhcp.log" | tr -d ' ')
assert_eq "${n}" "2" "a dead client restarts once inside the window"
n=$(sort -u "${T}/dhcp.log" | wc -l | tr -d ' ')
assert_eq "${n}" "1" "only the dhcp interface spawns a client"

out=$(cat "${T}/linkd.log")
assert_contains "${out}" "restart 1 in 1s" \
  "a client that exits is reaped, reported, and restart-armed"

# --- nothing configured -----------------------------------------------------
cat > "${T}/noclient.cnf" <<EOF
config_iface ${T}/net/interfaces
EOF

out=$(run_linkd "${T}/noclient.cnf")
assert_contains "${out}" "no dhcp_client configured" \
  "an unconfigured dhcp interface is an error, not a silent no-op"

# --- drop-in supplies the client --------------------------------------------
# Real fallback path, with /etc bind-mounted in a user namespace so the
# hardcoded /etc/linkd is exercised rather than a stand-in. No --config: the
# fallback only fires when the path was not given explicitly.
mkdir -p "${T}/etc/linkd"
cat > "${T}/etc/linkd/udhcpc.cnf" <<EOF
config_iface ${T}/net/interfaces
dhcp_client ${FIXTURE} --from-dropin {{interface}}
EOF

if unshare --user --map-root-user --mount --net true 2>/dev/null; then
  : > "${T}/dhcp.log"
  unshare --user --map-root-user --mount --net sh -c "
    mount --bind '${T}/etc' /etc || exit 1
    ${T}/bin/ip link add swp-test type dummy || exit 1
    timeout 15 env PATH='${T}/emptybin' DHCP_LOG='${T}/dhcp.log' \
      '${BIN}' --resync-interval 0
  " >"${T}/linkd.log" 2>&1 || true

  assert_file_contains "${T}/dhcp.log" "--from-dropin swp-test" \
    "/etc/linkd/*.cnf is read when /etc/linkd.cnf is absent"
else
  echo "SKIP: user namespaces unavailable, cannot bind-mount /etc"
fi

# --- unresolvable command ---------------------------------------------------
cat > "${T}/missing.cnf" <<EOF
config_iface ${T}/net/interfaces
dhcp_client ${T}/emptybin/definitely-not-here {{interface}}
EOF

out=$(run_linkd "${T}/missing.cnf")
assert_contains "${out}" "not found or not executable" \
  "a configured client that does not exist fails loudly"

# --- bounded restart sequence -------------------------------------------------
# fixture dies at once: spawns at ~0.1/1.1/3.1/7.1 s, exhausted past attempt 3
: > "${T}/dhcp.log"
out=$(run_linkd "${T}/render.cnf" 10)
for want in "restart 1 in 1s" "restart 2 in 2s" "restart 3 in 4s"; do
  assert_contains "${out}" "${want}" "backoff step: ${want}"
done
assert_contains "${out}" "restarts exhausted, lease will not be renewed" \
  "restarts stop after three and say so"
n=$(wc -l < "${T}/dhcp.log" | tr -d ' ')
assert_eq "${n}" "4" "one initial plus exactly three restart spawns"

# --- a stop cancels a pending restart ------------------------------------------
# death ~0.15 s arms restart 1 ~1.15 s; TERM 0.6 s finishes before the delay
: > "${T}/dhcp.log"
in_ns sh -c "
  ${T}/bin/ip link add swp-test type dummy
  env PATH='${T}/emptybin' DHCP_LOG='${T}/dhcp.log' \
    '${BIN}' --config '${T}/render.cnf' --resync-interval 0 \
    >'${T}/linkd3.log' 2>&1 &
  dpid=\$!
  sleep 0.6
  kill -TERM \$dpid
  i=0
  while kill -0 \$dpid 2>/dev/null && [ \$i -lt 30 ]; do sleep 0.1; i=\$((i + 1)); done
  kill -0 \$dpid 2>/dev/null && echo STUCK || echo EXITED
" > "${T}/stopmode" 2>&1
grep -q "EXITED" "${T}/stopmode" \
  || fail "daemon did not exit after TERM with a restart armed: $(cat "${T}/stopmode")"
echo "PASS: TERM exits while a restart is pending (restart task removed)"
n=$(grep -c 'dhcp: swp-test: started' "${T}/linkd3.log" | tr -d ' ')
assert_eq "${n}" "1" "no restart spawn after stop"

echo "==> test_dhcp done"
