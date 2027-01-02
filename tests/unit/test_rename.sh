#!/bin/sh
# rename CUR=NEW runs when ifup is called, before any procedure work
# (interfaces(5) INTERFACE RENAMING; ifupdown 0.8.41 main.c do_rename).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "${HERE}/../.." && pwd)
. "${HERE}/../helpers.sh"

echo "==> test_rename: rename on ifup call"

BUILD_DIR=$(ensure_built "${ROOT}")
BIN="${BUILD_DIR}/linkd"
T=$(mktemp -d)
trap 'rm -rf "${T}"' EXIT
mkdir -p "${T}/bin"
for c in ip ifup; do ln -s "${BIN}" "${T}/bin/$c"; done

cat > "${T}/interfaces" <<EOF
rename rsrc=rdst
iface rdst
    address 10.78.0.1/24
    pre-up echo \$IFACE >> ${T}/hookname

rename csrc=ctgt
iface csrc
    address 10.78.1.1/24
iface ctgt
    address 10.78.2.1/24
EOF

cat > "${T}/linkd.cnf" <<EOF
config_iface ${T}/interfaces
EOF

if ! unshare --user --map-root-user --net true 2>/dev/null; then
  echo "SKIP: netns unavailable, rename untested"
  exit 0
fi

unshare --user --map-root-user --net sh -c "
  ${BIN} --config ${T}/linkd.cnf --resync-interval 0 --ready-file ${T}/ready >${T}/linkd.log 2>&1 &
  dpid=\$!
  i=0
  while [ \$i -lt 100 ] && [ ! -f ${T}/ready ]; do sleep 0.1; i=\$((i + 1)); done
  ${T}/bin/ip link add rsrc type dummy
  ${T}/bin/ip link add csrc type dummy
  ${T}/bin/ip link add ctgt type dummy
  sleep 1
  ${T}/bin/ifup rsrc; echo \"UP1 \$?\" > ${T}/status
  i=0
  while [ \$i -lt 100 ] && ! ip -o addr show dev rdst 2>/dev/null | grep -q 10.78.0.1; do
    sleep 0.1; i=\$((i + 1))
  done
  echo \"GONE \$(ip -o link show rsrc 2>/dev/null | grep -c ': rsrc')\" >> ${T}/status
  echo \"ADDR \$(ip -o addr show dev rdst 2>/dev/null | grep -c 'inet ')\" >> ${T}/status
  ${T}/bin/ifup rsrc; echo \"UP2 \$?\" >> ${T}/status
  ${T}/bin/ifup csrc; echo \"UP3 \$?\" >> ${T}/status
  echo \"CSRC \$(ip -o link show csrc 2>/dev/null | grep -c ': csrc')\" >> ${T}/status
  kill -TERM \$dpid 2>/dev/null
  wait \$dpid 2>/dev/null || true
"

assert_file_contains "${T}/status" "UP1 0" "ifup renames the interface before the procedure"
assert_file_contains "${T}/status" "GONE 0" "the old name is gone after rename"
assert_file_contains "${T}/status" "ADDR 1" "address applied under the new name"
assert_file_contains "${T}/status" "UP2 0" "ifup on the old name is converted to the new name"
assert_file_contains "${T}/status" "UP3 1" "rename onto an existing name fails loudly"
assert_file_contains "${T}/status" "CSRC 1" "conflicted rename left the source untouched"
assert_file_contains "${T}/hookname" "rdst" "hook IFACE sees the renamed interface"

echo "==> test_rename done"
