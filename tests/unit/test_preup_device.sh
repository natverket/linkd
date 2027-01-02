#!/bin/sh
# device-from-pre-up: a non-controlled iface whose pre-up creates the device
# (slattach/PPP classic form, interfaces(5)); ifup must run pre-up before
# resolving the device, like ifupdown 0.8.41 main.c (verified: real ifup
# brings up a stanza whose device only exists after pre-up).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "${HERE}/../.." && pwd)
. "${HERE}/../helpers.sh"

echo "==> test_preup_device: device created by pre-up"

BUILD_DIR=$(ensure_built "${ROOT}")
BIN="${BUILD_DIR}/linkd"
T=$(mktemp -d)
trap 'rm -rf "${T}"' EXIT
mkdir -p "${T}/bin"
for c in ip ifup ifdown; do ln -s "${BIN}" "${T}/bin/$c"; done

cat > "${T}/interfaces" <<EOF
iface p1 inet static
    address 192.0.2.1
    pointopoint 192.0.2.2
    netmask 255.255.255.252
    pre-up ip link add p1 type dummy
    post-down echo PDN >> ${T}/hooks.log
EOF

cat > "${T}/linkd.cnf" <<EOF
config_iface ${T}/interfaces
EOF

if ! unshare --user --map-root-user --net true 2>/dev/null; then
  echo "SKIP: netns unavailable, pre-up device untested"
  exit 0
fi

: > "${T}/hooks.log"
unshare --user --map-root-user --net sh -c "
  ${BIN} --config ${T}/linkd.cnf --resync-interval 0 --ready-file ${T}/ready >${T}/linkd.log 2>&1 &
  dpid=\$!
  i=0
  while [ \$i -lt 100 ] && [ ! -f ${T}/ready ]; do sleep 0.1; i=\$((i + 1)); done
  sleep 1
  ${T}/bin/ifup p1; echo \"UP1 \$?\" > ${T}/status
  i=0
  while [ \$i -lt 100 ] && ! ip -o addr show dev p1 2>/dev/null | grep -q 192.0.2.1; do
    sleep 0.1; i=\$((i + 1))
  done
  echo \"ADDR \$(ip -o addr show dev p1 2>/dev/null | grep -c 'inet 192.0.2.1')\" >> ${T}/status
  echo \"PEER \$(ip -o addr show dev p1 2>/dev/null | grep -c 'peer 192.0.2.2/32')\" >> ${T}/status
  echo \"BRD \$(ip -o addr show dev p1 2>/dev/null | grep -c 'brd 192.0.2.3')\" >> ${T}/status
  echo \"FLAGS \$(ip -o link show p1 2>/dev/null | sed -n 's/.*p1: <\([^>]*\)>.*/\1/p')\" >> ${T}/status
  ${T}/bin/ifdown p1; echo \"DOWN \$?\" >> ${T}/status
  sleep 1
  echo \"ALIVE \$(ip -o link show p1 2>/dev/null | grep -c ': p1')\" >> ${T}/status
  echo \"DFLAGS \$(ip -o link show p1 2>/dev/null | sed -n 's/.*p1: <\([^>]*\)>.*/\1/p')\" >> ${T}/status
  kill -TERM \$dpid 2>/dev/null
  wait \$dpid 2>/dev/null || true
"

assert_file_contains "${T}/status" "UP1 0" "ifup succeeds on a stanza whose device comes from pre-up"
assert_file_contains "${T}/status" "ADDR 1" "address applied after pre-up created the device"
assert_file_contains "${T}/status" "PEER 1" "pointopoint applied as peer pairing"
assert_file_contains "${T}/status" "BRD 1" "implicit + broadcast derived from netmask"
assert_file_contains "${T}/status" "FLAGS BROADCAST,NOARP,UP,LOWER_UP" "link is admin-up with carrier after bring-up"
assert_file_contains "${T}/status" "DOWN 0" "ifdown succeeds"
assert_file_contains "${T}/status" "ALIVE 1" "non-controlled device survives ifdown"
assert_file_contains "${T}/status" "DFLAGS BROADCAST,NOARP" "ifdown left the link down"
assert_file_contains "${T}/hooks.log" "PDN" "post-down hook ran"

echo "==> test_preup_device done"
